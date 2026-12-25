// A destroyed army's traditions lost when a save is loaded (base game bug).
//
// An army or navy that is destroyed keeps its legacy (name, emblem, traditions) in the faction's legacy pool, so
// a new general can reinstate it. Each tradition is saved as (skill key, tier, indent, level). On load the skill
// loader (fn 0x109e1d30) builds the legacy's skill tree and finds each tradition's node by (tier, indent); the
// tree holds the nodes limited to the owner's faction and subculture only when the faction's database record
// (FACTION +0x800) is set, and otherwise only the nodes that name no faction. The faction loader
// (fn 0x106ca3c0) loads the two legacy pools before it reads the faction key and sets that record, so a
// tradition whose node is limited to some factions (for example att_trad_army_eastern_2_self_sufficiency_eos for
// the Lakhmids) finds another node at its position and is dropped. The reinstated army then comes back without
// it, and the next save keeps it so. Armies that are alive load later and keep their traditions.
//
// While enabled, three calls of the game's code are redirected:
//  A. In the faction loader, the reader-values getter called just before the army legacy pool: after the getter,
//     the faction key is read from the values reader and its record is looked up as the game does. Nothing is
//     written to the faction.
//  C. In the legacy loader, the call of the skill loader: for a legacy of that faction (the pools are the only
//     legacies the faction loader builds), FACTION +0x800 is set to the record for that call only and put back
//     to null right after, so the tree is built as for a living army. Nothing else the faction loader builds
//     sees the record before the game sets it.
//  B. In the faction loader, the game's read of the faction key: the key read at A is handed back instead of
//     reading again, so the reader stays where the game expects it and the game's own lookup and the code after
//     it run unchanged. There is no branch between A and B, so B always takes the key A read.
// A faction whose record is already set at A is left alone. All three are removed on Lua teardown.
#include "../common/tw.h"
#include "../common/log.h"
#include "game_api.h"
#include "tw_types.h"

#include <windows.h>
#include <intrin.h>
#include <cstdint>
#include <cstring>

namespace {
using ReaderValuesFn = void*(__thiscall*)(void* reader);
using StringInitFn   = twdll::TW_CAString*(__thiscall*)(twdll::TW_CAString* str);
using ReadStringFn   = void*(__thiscall*)(void* values, twdll::TW_CAString* out);
using ModelOfFn      = void*(__thiscall*)(void* model_source);
using FactionTableFn = void*(__thiscall*)(void* model);
using FactionByKeyFn = twdll::TW_FactionRecord*(__thiscall*)(void* table, const twdll::TW_CAString* key);
using SkillsLoadFn   = void(__thiscall*)(void* skills, void* reader, twdll::TW_Faction* owner);

// Call offsets in the three signatures (game_sigs.cpp).
constexpr size_t kSiteACall         = 0x1A;  // faction loader: call reader_values before the army legacy pool
constexpr size_t kSiteBReaderValues = 0x07;  // faction loader: call reader_values
constexpr size_t kSiteBStringInit   = 0x1C;  // call string init
constexpr size_t kSiteBReadString   = 0x2B;  // call read string (the faction key)
constexpr size_t kSiteBModelOf      = 0x4B;  // call model of
constexpr size_t kSiteBFactionTable = 0x52;  // call factions table
constexpr size_t kSiteBFactionByKey = 0x61;  // call faction record by key
constexpr size_t kSiteCCall         = 0x1A;  // legacy loader: call skill loader

// How many legacies are logged per process, so the log shows the fix working without flooding it.
constexpr int kLogLegacies = 4;

ReaderValuesFn g_reader_values  = nullptr;
StringInitFn   g_string_init    = nullptr;
ReadStringFn   g_read_string    = nullptr;
ModelOfFn      g_model_of       = nullptr;
FactionTableFn g_faction_table  = nullptr;
FactionByKeyFn g_faction_by_key = nullptr;
SkillsLoadFn   g_skills_load    = nullptr;

int32_t g_site_a_original_rel = 0;
int32_t g_site_b_original_rel = 0;
int32_t g_site_c_original_rel = 0;
bool    g_fix_on = false;
int     g_logged = 0;
int     g_legacies = 0;

// The key and record read at A, waiting for B of the same faction load.
struct PendingKey {
    void*                    values  = nullptr;
    twdll::TW_Faction*       faction = nullptr;
    twdll::TW_FactionRecord* record  = nullptr;
    twdll::TW_CAString       key     = {};
};
PendingKey g_pending;

const uint8_t* call_target(const uint8_t* call) {
    int32_t rel = 0;
    memcpy(&rel, call + 1, 4);
    return call + 5 + rel;
}

int32_t rel_to(const uint8_t* call, const void* target) {
    return static_cast<int32_t>(reinterpret_cast<intptr_t>(target) - reinterpret_cast<intptr_t>(call + 5));
}

bool write_rel32(uint8_t* call, int32_t rel) {
    DWORD old_protect = 0;
    if (!VirtualProtect(call + 1, 4, PAGE_EXECUTE_READWRITE, &old_protect)) {
        Log("[twdll] EnableLegacyTraditionsLoadFix: VirtualProtect failed (%lu)", GetLastError());
        return false;
    }
    memcpy(call + 1, &rel, 4);
    VirtualProtect(call + 1, 4, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), call, 5);
    return true;
}

// A: replaces the faction loader's call of reader_values just before the army legacy pool.
void* __fastcall hooked_pool_reader_values(void* reader, void* /*edx*/) {
    void* values = g_reader_values(reader);
    // The faction loader's frame starts right after our return address (stack ABI, no argument pushed).
    auto* frame = reinterpret_cast<twdll::TW_FactionLoadFrame*>(
        static_cast<uint8_t*>(_AddressOfReturnAddress()) + sizeof(void*));
    twdll::TW_Faction* faction = frame->m_faction;
    // A key B never took cannot happen (no branch between A and B); if it did, its string is left to leak.
    g_pending = PendingKey{};
    if (!faction || faction->m_faction_record || !values) return values;

    g_string_init(&g_pending.key);
    g_read_string(values, &g_pending.key);
    g_pending.values = values;
    g_pending.faction = faction;
    if (g_pending.key.m_len != 0)
        g_pending.record = g_faction_by_key(g_faction_table(g_model_of(frame->m_model_source)), &g_pending.key);
    return values;
}

// C: replaces the legacy loader's call of the skill loader.
void __fastcall hooked_legacy_skills_load(void* skills, void* /*edx*/, void* reader, twdll::TW_Faction* owner) {
    if (!owner || owner != g_pending.faction || !g_pending.record || owner->m_faction_record) {
        g_skills_load(skills, reader, owner);
        return;
    }
    owner->m_faction_record = g_pending.record;
    g_skills_load(skills, reader, owner);
    owner->m_faction_record = nullptr;
    ++g_legacies;
    if (g_logged < kLogLegacies) {
        ++g_logged;
        Log("[twdll] EnableLegacyTraditionsLoadFix: %s legacy traditions loaded with the faction's skill tree",
            g_pending.key.m_data);
    }
}

// B: replaces the faction loader's read of the faction key.
void* __fastcall hooked_faction_key_read(void* values, void* /*edx*/, twdll::TW_CAString* out) {
    if (g_pending.values && values == g_pending.values) {
        // `out` was just initialised empty by the game (no allocation), so moving the string in loses nothing.
        *out = g_pending.key;
        g_pending = PendingKey{};
        return values;   // the game's reader returns itself
    }
    return g_read_string(values, out);
}
} // namespace

bool legacy_traditions_load_fix_available() {
    return g_faction_load_legacy_pools_addr != 0 && g_faction_load_key_read_addr != 0 &&
           g_legacy_load_skills_addr != 0;
}

bool install_legacy_traditions_load_fix() {
    if (g_fix_on) return true;
    if (!legacy_traditions_load_fix_available()) return false;
    uint8_t* a = reinterpret_cast<uint8_t*>(g_faction_load_legacy_pools_addr);
    uint8_t* b = reinterpret_cast<uint8_t*>(g_faction_load_key_read_addr);
    uint8_t* c = reinterpret_cast<uint8_t*>(g_legacy_load_skills_addr);
    const size_t b_calls[] = {kSiteBReaderValues, kSiteBStringInit, kSiteBReadString,
                              kSiteBModelOf, kSiteBFactionTable, kSiteBFactionByKey};
    if (a[kSiteACall] != 0xE8 || c[kSiteCCall] != 0xE8) {
        Log("[twdll] EnableLegacyTraditionsLoadFix: the call sites do not match - not patched");
        return false;
    }
    for (size_t off : b_calls) {
        if (b[off] != 0xE8) {
            Log("[twdll] EnableLegacyTraditionsLoadFix: the key read site does not match - not patched");
            return false;
        }
    }
    if (call_target(a + kSiteACall) != call_target(b + kSiteBReaderValues)) {
        Log("[twdll] EnableLegacyTraditionsLoadFix: the pool site does not call the reader-values getter - not patched");
        return false;
    }
    g_reader_values  = reinterpret_cast<ReaderValuesFn>(const_cast<uint8_t*>(call_target(b + kSiteBReaderValues)));
    g_string_init    = reinterpret_cast<StringInitFn>(const_cast<uint8_t*>(call_target(b + kSiteBStringInit)));
    g_read_string    = reinterpret_cast<ReadStringFn>(const_cast<uint8_t*>(call_target(b + kSiteBReadString)));
    g_model_of       = reinterpret_cast<ModelOfFn>(const_cast<uint8_t*>(call_target(b + kSiteBModelOf)));
    g_faction_table  = reinterpret_cast<FactionTableFn>(const_cast<uint8_t*>(call_target(b + kSiteBFactionTable)));
    g_faction_by_key = reinterpret_cast<FactionByKeyFn>(const_cast<uint8_t*>(call_target(b + kSiteBFactionByKey)));
    g_skills_load    = reinterpret_cast<SkillsLoadFn>(const_cast<uint8_t*>(call_target(c + kSiteCCall)));

    memcpy(&g_site_a_original_rel, a + kSiteACall + 1, 4);
    memcpy(&g_site_b_original_rel, b + kSiteBReadString + 1, 4);
    memcpy(&g_site_c_original_rel, c + kSiteCCall + 1, 4);
    g_pending = PendingKey{};
    // B and C before A: A is what starts a pending key, B must be in place to take it.
    if (!write_rel32(b + kSiteBReadString, rel_to(b + kSiteBReadString, reinterpret_cast<void*>(&hooked_faction_key_read))))
        return false;
    if (!write_rel32(c + kSiteCCall, rel_to(c + kSiteCCall, reinterpret_cast<void*>(&hooked_legacy_skills_load)))) {
        write_rel32(b + kSiteBReadString, g_site_b_original_rel);
        return false;
    }
    if (!write_rel32(a + kSiteACall, rel_to(a + kSiteACall, reinterpret_cast<void*>(&hooked_pool_reader_values)))) {
        write_rel32(c + kSiteCCall, g_site_c_original_rel);
        write_rel32(b + kSiteBReadString, g_site_b_original_rel);
        return false;
    }
    g_legacies = 0;
    g_fix_on = true;
    return true;
}

void remove_legacy_traditions_load_fix() {
    if (!g_fix_on) return;
    // A first, so no new key is read; then C and B.
    write_rel32(reinterpret_cast<uint8_t*>(g_faction_load_legacy_pools_addr) + kSiteACall, g_site_a_original_rel);
    write_rel32(reinterpret_cast<uint8_t*>(g_legacy_load_skills_addr) + kSiteCCall, g_site_c_original_rel);
    write_rel32(reinterpret_cast<uint8_t*>(g_faction_load_key_read_addr) + kSiteBReadString, g_site_b_original_rel);
    if (g_legacies) Log("[twdll] EnableLegacyTraditionsLoadFix: %d legacies loaded with their faction's skill tree", g_legacies);
    g_pending = PendingKey{};
    g_fix_on = false;
}
