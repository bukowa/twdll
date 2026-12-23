/// @module twdll.battle
/// Battle functions and hooks for Total War: Attila.
///
/// To use twdll in battles, load it inside `battle_scripted.lua`:
///
///     -- In battle_scripted.lua:
///     local twdll = package.loadlib("twdll", "luaopen_twdll")()
///     twdll.battle.EnableSmeHealthBars(true)
#include "../common/tw.h"
#include "../common/campaign_hooks.h"
#include "game_api.h"
#include "tw_types.h"
#include <MinHook.h>

#include <windows.h>
#include <cstdio>
#include <cstring>

using twdll::TW_Battle;
using twdll::TW_ReinforcementsManager;
using twdll::TW_BattleLandUnitCardStyle;
using twdll::TW_BattleHealthBar;
using twdll::TW_UnitCardUpdateInfo;
using twdll::TW_BattleUIUnit;
using twdll::TW_BattleUnit;
using twdll::TW_BattleSquadTask;
using twdll::TW_SquadTaskAttackUnitMissile;
using twdll::TW_BattleEntity;

bool building_scale_available();
bool install_building_scale();
void remove_building_scale();
bool imposter_boxes_available();
bool set_imposter_box(const char* skeleton, float half_size, float bottom, float top);
void clear_imposter_box(const char* skeleton);
void remove_imposter_boxes();
bool mount_attack_sprites_available();
bool install_mount_attack_sprites();
void remove_mount_attack_sprites();

static TW_Battle* g_battle = nullptr;
static void*      orig_battle_ctor = nullptr;
static void*      orig_battle_dtor = nullptr;
static uintptr_t  battle_ctor_addr = 0;
static uintptr_t  battle_dtor_addr = 0;

typedef int(__thiscall* t_update_information_changed)(TW_BattleLandUnitCardStyle* self, TW_UnitCardUpdateInfo* info);
static t_update_information_changed orig_update_information_changed = nullptr;
static uintptr_t update_card_info_hook_addr = 0;

namespace { void remove_guard_hooks(); }   // EnableGuardModeToggle, defined below

typedef void(__thiscall* t_battle_health_bar_on_update_pulse)(TW_BattleHealthBar* self, int a2);
static t_battle_health_bar_on_update_pulse orig_battle_health_bar_on_update_pulse = nullptr;
static uintptr_t battle_health_bar_hook_addr = 0;
// &BATTLE_UI::s_ui, read from the function's first instruction before MinHook overwrites it.
static void**    g_battle_ui_singleton_var = nullptr;

// Which callers want the update_information_changed hook. The hook stays installed while
// either is on; the BattleHealthBar hook belongs to the SME mode only.
static bool g_sme_health_bars = false;      // EnableSmeHealthBars
static bool g_unit_card_hit_points = false; // EnableUnitCardHitPoints

typedef void(__thiscall* t_calc_hit_points)(TW_BattleUnit* self, uint32_t* current, uint32_t* max);

typedef void(__thiscall* t_health_bar_set_values)(TW_BattleHealthBar* self, float current, float max);

static bool  battle_model_readable_from_ui();
static float unit_hit_point_fraction(const TW_BattleUIUnit* ui_unit);

// The bar on a unit's flag (unit_ID layout, BattleHealthBar with use_hit_points = false) shows the
// men count: SetValues(men alive, full unit size). With EnableUnitCardHitPoints it is given the
// same value as the unit card (unit_hit_point_fraction) through the game's own setter, on a 0..1000
// scale; the game keeps animating the fill. While the battle model is owned by the simulation thread
// the game's update does nothing, and neither does this.
static void __fastcall HookedBattleHealthBarOnUpdatePulse(TW_BattleHealthBar* self, void* /*edx*/, int a2) {
    if (g_unit_card_hit_points && self && self->m_unit && g_battle_health_bar_set_values_addr) {
        if (!battle_model_readable_from_ui()) return;
        const float fraction = unit_hit_point_fraction(self->m_unit);
        if (fraction >= 0.0f) {
            reinterpret_cast<t_health_bar_set_values>(g_battle_health_bar_set_values_addr)(self, fraction * 1000.0f, 1000.0f);
            return;
        }
    }
    if (g_sme_health_bars && self && self->m_unit && self->m_unit->m_num_men_initial == 1) {
        self->m_is_using_hit_points = true;
    }
    orig_battle_health_bar_on_update_pulse(self, a2);
}

// The battle model may be owned by the simulation thread while the UI updates. The game's
// own hit-point bar (BattleHealthBar::OnUpdatePulse) skips reading units then; this is the
// same test: BATTLE_UI::s_ui->m_battle_env (+0x118), m_multi_thread_model (+0x64428) and
// m_battle_model_owner (+0x640A8) == 1. The s_ui address comes from that function's first
// instruction (mov eax, [s_ui]), read once before the hook patches it.
static bool battle_model_readable_from_ui() {
    void** s_ui_var = g_battle_ui_singleton_var;
    if (!s_ui_var || !*s_ui_var) return false;
    const char* env = *reinterpret_cast<const char* const*>(static_cast<const char*>(*s_ui_var) + 0x118);
    if (!env) return false;
    const bool multi_thread = *reinterpret_cast<const bool*>(env + 0x64428);
    const int  owner        = *reinterpret_cast<const int*>(env + 0x640A8);
    return !(multi_thread && owner == 1);
}

// Unit hit points as a fraction of the unit at full strength:
//   men:     (hit points of the living men / their full hit points) x (living men / full unit size)
//   engines: added for artillery, from the game's own UNIT::calculate_engine_hit_points.
// A one-man unit gives its entity's hit points / full hit points (the SME bar).
// Returns a negative value when the unit cannot be read.
static float unit_hit_point_fraction(const TW_BattleUIUnit* ui_unit) {
    TW_BattleUnit* unit = ui_unit->m_unit;
    if (!unit || ui_unit->m_num_men_initial == 0) return -1.0f;

    double men_current = 0.0;
    double men_full = 0.0;
    const int alive = unit->m_men.size();
    if (alive > 0 && !unit->m_men.data()) return -1.0f;
    for (int i = 0; i < alive; ++i) {
        const TW_BattleEntity* ent = unit->m_men[i];
        if (!ent) continue;
        men_current += ent->m_hit_points;
        men_full += ent->m_full_hit_points;
    }
    // Full-strength hit points: the living men's average full hit points x full unit size.
    double current = men_current;
    double maximum = alive > 0 ? men_full / alive * ui_unit->m_num_men_initial : 0.0;

    if (ui_unit->m_num_engines_initial != 0 && g_unit_calc_engine_hit_points_addr) {
        uint32_t engine_current = 0, engine_max = 0;
        reinterpret_cast<t_calc_hit_points>(g_unit_calc_engine_hit_points_addr)(unit, &engine_current, &engine_max);
        current += engine_current;
        maximum += engine_max;
    }
    if (maximum <= 0.0) return alive == 0 ? 0.0f : -1.0f;
    const double fraction = current / maximum;
    return static_cast<float>(fraction > 1.0 ? 1.0 : fraction);
}

static int __fastcall HookedUpdateInformationChanged(TW_BattleLandUnitCardStyle* self, void* /*edx*/, TW_UnitCardUpdateInfo* info) {
    int res = orig_update_information_changed(self, info);

    if (!self || !self->m_unit || !info) return res;
    const TW_BattleUIUnit* ui_unit = self->m_unit;
    if (!g_unit_card_hit_points && !(g_sme_health_bars && ui_unit->m_num_men_initial == 1)) return res;

    if (!battle_model_readable_from_ui()) {
        // Keep the value the card already shows (BattleLandUnitCardStyle cached
        // percent_men_left at +0x38) instead of flicking back to the men count.
        const float shown = *reinterpret_cast<const float*>(reinterpret_cast<const char*>(self) + 0x38);
        if (shown >= 0.0f && shown <= 1.0f) info->percent_men_left = shown;
        return res;
    }
    const float fraction = unit_hit_point_fraction(ui_unit);
    if (fraction >= 0.0f) info->percent_men_left = fraction;
    return res;
}

static void LogBattleCtor(void* ptr) {
    g_battle = static_cast<TW_Battle*>(ptr);
    Log("[twdll] BATTLE ctor hooked — g_battle = 0x%08X",
        static_cast<unsigned int>(reinterpret_cast<uintptr_t>(ptr)));
}

static void LogBattleDtor(void* ptr) {
    Log("[twdll] BATTLE dtor hooked — 0x%08X",
        static_cast<unsigned int>(reinterpret_cast<uintptr_t>(ptr)));
    g_battle = nullptr;
}

__declspec(naked) static void HookedBattleCtor() {
    __asm {
        pushad
        push ecx
        call LogBattleCtor
        add esp, 4
        popad
        jmp dword ptr [orig_battle_ctor]
    }
}

__declspec(naked) static void HookedBattleDtor() {
    __asm {
        pushad
        push ecx
        call LogBattleDtor
        add esp, 4
        popad
        jmp dword ptr [orig_battle_dtor]
    }
}

static bool install_update_info_hook() {
    if (update_card_info_hook_addr) return true;
    if (!g_update_card_info_addr) {
        Log("[twdll] [BATTLE] update_information_changed signature not resolved");
        return false;
    }
    MH_STATUS mhs = MH_CreateHook(reinterpret_cast<void*>(g_update_card_info_addr),
                                  reinterpret_cast<void*>(HookedUpdateInformationChanged),
                                  reinterpret_cast<void**>(&orig_update_information_changed));
    if (mhs != MH_OK) {
        Log("[twdll] [BATTLE] MH_CreateHook (update_information_changed) failed (%d)", mhs);
        orig_update_information_changed = nullptr;
        return false;
    }
    mhs = MH_EnableHook(reinterpret_cast<void*>(g_update_card_info_addr));
    if (mhs != MH_OK) {
        Log("[twdll] [BATTLE] MH_EnableHook (update_information_changed) failed (%d)", mhs);
        MH_RemoveHook(reinterpret_cast<void*>(g_update_card_info_addr));
        orig_update_information_changed = nullptr;
        return false;
    }
    update_card_info_hook_addr = g_update_card_info_addr;
    Log("[twdll] [BATTLE] update_information_changed hook enabled");
    return true;
}

static void uninstall_update_info_hook() {
    if (update_card_info_hook_addr) {
        MH_DisableHook(reinterpret_cast<void*>(update_card_info_hook_addr));
        MH_RemoveHook(reinterpret_cast<void*>(update_card_info_hook_addr));
        update_card_info_hook_addr = 0;
        Log("[twdll] [BATTLE] update_information_changed hook disabled");
    }
    orig_update_information_changed = nullptr;
}

static bool install_health_bar_hook() {
    if (battle_health_bar_hook_addr) return true;
    if (!g_battle_health_bar_on_update_pulse_addr) {
        Log("[twdll] [BATTLE] BattleHealthBar::OnUpdatePulse signature not resolved");
        return false;
    }
    if (!g_battle_ui_singleton_var)
        g_battle_ui_singleton_var = *reinterpret_cast<void***>(g_battle_health_bar_on_update_pulse_addr + 1);
    MH_STATUS mhs = MH_CreateHook(reinterpret_cast<void*>(g_battle_health_bar_on_update_pulse_addr),
                                  reinterpret_cast<void*>(HookedBattleHealthBarOnUpdatePulse),
                                  reinterpret_cast<void**>(&orig_battle_health_bar_on_update_pulse));
    if (mhs != MH_OK) {
        Log("[twdll] [BATTLE] MH_CreateHook (BattleHealthBar::OnUpdatePulse) failed (%d)", mhs);
        orig_battle_health_bar_on_update_pulse = nullptr;
        return false;
    }
    mhs = MH_EnableHook(reinterpret_cast<void*>(g_battle_health_bar_on_update_pulse_addr));
    if (mhs != MH_OK) {
        Log("[twdll] [BATTLE] MH_EnableHook (BattleHealthBar::OnUpdatePulse) failed (%d)", mhs);
        MH_RemoveHook(reinterpret_cast<void*>(g_battle_health_bar_on_update_pulse_addr));
        orig_battle_health_bar_on_update_pulse = nullptr;
        return false;
    }
    battle_health_bar_hook_addr = g_battle_health_bar_on_update_pulse_addr;
    Log("[twdll] [BATTLE] BattleHealthBar::OnUpdatePulse hook enabled");
    return true;
}

static void uninstall_health_bar_hook() {
    if (battle_health_bar_hook_addr) {
        MH_DisableHook(reinterpret_cast<void*>(battle_health_bar_hook_addr));
        MH_RemoveHook(reinterpret_cast<void*>(battle_health_bar_hook_addr));
        battle_health_bar_hook_addr = 0;
        Log("[twdll] [BATTLE] BattleHealthBar::OnUpdatePulse hook disabled");
    }
    orig_battle_health_bar_on_update_pulse = nullptr;
}

// Installs or removes the card hooks so they match the two modes.
static bool sync_card_hooks() {
    bool ok = true;
    if (g_sme_health_bars || g_unit_card_hit_points) ok = install_update_info_hook() && ok;
    else uninstall_update_info_hook();
    if (g_sme_health_bars || g_unit_card_hit_points) ok = install_health_bar_hook() && ok;
    else uninstall_health_bar_hook();
    return ok;
}

static void uninstall_card_hook() {
    g_sme_health_bars = false;
    g_unit_card_hit_points = false;
    uninstall_update_info_hook();
    uninstall_health_bar_hook();
}

// Thrones of Britannia's version of BUILDING_PIECE::kill_all_entities_within_killzone. When a
// wall or tower piece is destroyed (by siege weapons, or a tower collapsing on capture) the game
// kills men around it. ToB runs the same code with three changes, copied here:
//  1. Men standing on a fort wall farther than 7 m (Attila: 10 m) from the piece only stumble.
//     The compare reads a 10.0 constant that 300+ other instructions share, so its address
//     operand is pointed at a twdll float instead.
//  2. The kill area is the 2D collision outline of destruction level index - 1 (clamped at 0),
//     i.e. the piece as it stood, not the outline of the level it is collapsing to. Attila's
//     instructions are 6 bytes too short for ToB's, so the 7-byte index load jumps to a small
//     code cave that does ToB's load and jumps back.
//  3. BUILDING_PIECE::set_destruction_level does not call the kill zone at all when the piece's
//     building is a fort tower (building -> record -> category == BBCT_FORT_TOWER), so a tower
//     collapsing on capture or under artillery kills nobody. The 7-byte "mov ecx, ebp; call
//     kill zone" jumps to a code cave that makes ToB's category test first.
// The 16.5 m radius for men on the ground and the 90 % chance are the same in both games.
namespace {
constexpr uintptr_t kWallRadiusOperandOffset = 0x15;   // m32 of "comiss xmm0, [10.0]"
constexpr size_t    kOutlineLoadSize = 7;              // movzx ecx, byte ptr [ebx+0x159]
constexpr uintptr_t kKillzoneCallOffset = 0xC;         // mov ecx, ebp; call kill zone
constexpr size_t    kKillzoneCallSize = 7;
constexpr uint8_t   kFortTowerCategory = 0x13;         // BBCT_FORT_TOWER
float     g_tob_wall_radius = 7.0f;
uint32_t  g_wall_radius_original_operand = 0;
uint8_t   g_outline_original_bytes[kOutlineLoadSize] = {};
uint8_t   g_call_original_bytes[kKillzoneCallSize] = {};
uint8_t*  g_outline_cave = nullptr;
bool      g_tob_killzone_on = false;

// Stores into buf the rel32 that, placed at address `at` (the operand of a jmp/call), reaches target.
void set_rel32(uint8_t* buf, const uint8_t* at, const void* target) {
    const int32_t rel = static_cast<int32_t>(reinterpret_cast<intptr_t>(target) -
                                             reinterpret_cast<intptr_t>(at + 4));
    memcpy(buf, &rel, 4);
}

// Same, for an operand written in place (the caves).
void put_rel32(uint8_t* at, const void* target) { set_rel32(at, at, target); }

bool write_code(void* dst, const void* src, size_t n) {
    DWORD old_protect = 0;
    if (!VirtualProtect(dst, n, PAGE_EXECUTE_READWRITE, &old_protect)) {
        Log("[twdll] EnableToBCollapseKillZone: VirtualProtect failed (%lu)", GetLastError());
        return false;
    }
    memcpy(dst, src, n);
    VirtualProtect(dst, n, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), dst, n);
    return true;
}

bool install_tob_killzone() {
    if (g_tob_killzone_on) return true;
    uint8_t* load = reinterpret_cast<uint8_t*>(g_killzone_outline_index_addr);
    uint32_t* operand = reinterpret_cast<uint32_t*>(g_killzone_wall_radius_addr + kWallRadiusOperandOffset);

    // The compare must still read the game's 10.0 (guards against a different build).
    const float* current = reinterpret_cast<const float*>(static_cast<uintptr_t>(*operand));
    MEMORY_BASIC_INFORMATION mbi = {};
    if (!VirtualQuery(current, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT || *current != 10.0f) {
        Log("[twdll] EnableToBCollapseKillZone: wall radius operand does not read 10.0 - not patched");
        return false;
    }

    // The kill zone call site must still be "mov ecx, ebp; call rel32".
    uint8_t* call_site = reinterpret_cast<uint8_t*>(g_killzone_call_addr + kKillzoneCallOffset);
    if (call_site[0] != 0x8B || call_site[1] != 0xCD || call_site[2] != 0xE8) {
        Log("[twdll] EnableToBCollapseKillZone: kill zone call site does not match - not patched");
        return false;
    }
    int32_t kill_rel = 0;
    memcpy(&kill_rel, call_site + 3, 4);
    const uint8_t* kill_fn = call_site + kKillzoneCallSize + kill_rel;

    // Two caves in one page: the outline index load at +0, the tower test at +32.
    uint8_t* cave = static_cast<uint8_t*>(VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!cave) {
        Log("[twdll] EnableToBCollapseKillZone: VirtualAlloc failed (%lu)", GetLastError());
        return false;
    }

    // Outline cave: movzx ecx, byte ptr [ebx+0x159]; sub ecx, 1; adc ecx, 0; jmp back
    // (sub sets CF when the index was 0, adc then brings -1 back to 0: ToB's clamp).
    const uint8_t outline_body[] = {0x0F, 0xB6, 0x8B, 0x59, 0x01, 0x00, 0x00,   // movzx ecx, byte ptr [ebx+0x159]
                                    0x83, 0xE9, 0x01,                           // sub ecx, 1
                                    0x83, 0xD1, 0x00,                           // adc ecx, 0
                                    0xE9, 0, 0, 0, 0};                          // jmp back
    memcpy(cave, outline_body, sizeof(outline_body));
    put_rel32(cave + sizeof(outline_body) - 4, load + kOutlineLoadSize);

    // Tower cave (ebp = the BUILDING_PIECE): skip the kill zone for fort tower pieces.
    uint8_t* tower_cave = cave + 32;
    const uint8_t tower_body[] = {0x8B, 0x4D, 0x38,                       // mov ecx, [ebp+0x38]   piece -> building
                                  0x8B, 0x49, 0x30,                       // mov ecx, [ecx+0x30]   -> building record
                                  0x8B, 0x49, 0x10,                       // mov ecx, [ecx+0x10]   -> category
                                  0x83, 0x39, kFortTowerCategory,         // cmp dword ptr [ecx], 0x13
                                  0x74, 0x07,                             // je back
                                  0x8B, 0xCD,                             // mov ecx, ebp
                                  0xE8, 0, 0, 0, 0,                       // call kill zone
                                  0xE9, 0, 0, 0, 0};                      // back: jmp after the call
    memcpy(tower_cave, tower_body, sizeof(tower_body));
    put_rel32(tower_cave + 17, kill_fn);
    put_rel32(tower_cave + 22, call_site + kKillzoneCallSize);
    FlushInstructionCache(GetCurrentProcess(), cave, 64);

    // "jmp cave; nop; nop" written over the game's 7 bytes (rel32 relative to the game address).
    uint8_t outline_jump[kOutlineLoadSize] = {0xE9, 0, 0, 0, 0, 0x90, 0x90};
    set_rel32(outline_jump + 1, load + 1, cave);
    uint8_t call_jump[kKillzoneCallSize] = {0xE9, 0, 0, 0, 0, 0x90, 0x90};
    set_rel32(call_jump + 1, call_site + 1, tower_cave);

    memcpy(g_outline_original_bytes, load, kOutlineLoadSize);
    memcpy(g_call_original_bytes, call_site, kKillzoneCallSize);
    g_wall_radius_original_operand = *operand;
    const uint32_t radius_ptr = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&g_tob_wall_radius));
    if (!write_code(operand, &radius_ptr, 4)) {
        VirtualFree(cave, 0, MEM_RELEASE);
        return false;
    }
    if (!write_code(load, outline_jump, kOutlineLoadSize)) {
        write_code(operand, &g_wall_radius_original_operand, 4);
        VirtualFree(cave, 0, MEM_RELEASE);
        return false;
    }
    if (!write_code(call_site, call_jump, kKillzoneCallSize)) {
        write_code(load, g_outline_original_bytes, kOutlineLoadSize);
        write_code(operand, &g_wall_radius_original_operand, 4);
        VirtualFree(cave, 0, MEM_RELEASE);
        return false;
    }
    g_outline_cave = cave;
    g_tob_killzone_on = true;
    return true;
}

void remove_tob_killzone() {
    if (!g_tob_killzone_on) return;
    write_code(reinterpret_cast<void*>(g_killzone_call_addr + kKillzoneCallOffset), g_call_original_bytes, kKillzoneCallSize);
    write_code(reinterpret_cast<void*>(g_killzone_outline_index_addr), g_outline_original_bytes, kOutlineLoadSize);
    write_code(reinterpret_cast<void*>(g_killzone_wall_radius_addr + kWallRadiusOperandOffset),
               &g_wall_radius_original_operand, 4);
    // The cave is left allocated: a thread could still be inside it for a few instructions.
    g_tob_killzone_on = false;
    Log("[twdll] EnableToBCollapseKillZone: game kill zone restored");
}
} // namespace

// EMPIREBATTLE::MANAGER ctor/dtor signatures resolve directly to the function
// entry points, so the hooks install straight onto the resolved addresses.
void install_battle_hook() {
    const char* label = "BATTLE";

    if (!g_battle_ctor_addr || !g_battle_dtor_addr) {
        Log("[twdll] [%s] ctor/dtor signatures not resolved", label);
        return;
    }

    MH_STATUS mhs = MH_CreateHook(reinterpret_cast<void*>(g_battle_ctor_addr),
                                  reinterpret_cast<void*>(HookedBattleCtor),
                                  reinterpret_cast<void**>(&orig_battle_ctor));
    if (mhs == MH_OK) battle_ctor_addr = g_battle_ctor_addr;
    if (mhs != MH_OK) {
        Log("[twdll] [%s] MH_CreateHook (ctor) failed (%d)", label, mhs);
        return;
    }

    mhs = MH_EnableHook(reinterpret_cast<void*>(battle_ctor_addr));
    if (mhs != MH_OK) {
        Log("[twdll] [%s] MH_EnableHook (ctor) failed (%d)", label, mhs);
        return;
    }

    mhs = MH_CreateHook(reinterpret_cast<void*>(g_battle_dtor_addr),
                        reinterpret_cast<void*>(HookedBattleDtor),
                        reinterpret_cast<void**>(&orig_battle_dtor));
    if (mhs == MH_OK) battle_dtor_addr = g_battle_dtor_addr;
    if (mhs != MH_OK) {
        Log("[twdll] [%s] MH_CreateHook (dtor) failed (%d)", label, mhs);
        return;
    }

    mhs = MH_EnableHook(reinterpret_cast<void*>(battle_dtor_addr));
    if (mhs != MH_OK) {
        Log("[twdll] [%s] MH_EnableHook (dtor) failed (%d)", label, mhs);
        return;
    }

    Log("[twdll] [%s] hooks installed OK", label);
}

void uninstall_battle_hook() {
    uninstall_card_hook();
    remove_tob_killzone();
    remove_building_scale();
    remove_imposter_boxes();
    remove_mount_attack_sprites();
    remove_guard_hooks();

    if (battle_ctor_addr) {
        MH_DisableHook(reinterpret_cast<void*>(battle_ctor_addr));
        MH_RemoveHook(reinterpret_cast<void*>(battle_ctor_addr));
        battle_ctor_addr = 0;
    }
    if (battle_dtor_addr) {
        MH_DisableHook(reinterpret_cast<void*>(battle_dtor_addr));
        MH_RemoveHook(reinterpret_cast<void*>(battle_dtor_addr));
        battle_dtor_addr = 0;
    }
    g_battle = nullptr;
    orig_battle_ctor = nullptr;
    orig_battle_dtor = nullptr;
}

/***
Returns live runtime telemetry and reinforcement structure about the current tactical battle.
Returns nil while no battle is active (e.g. on the campaign map).

When inside a battle, returns a table with fields:
- `battle` (string): hexadecimal memory address of the `BATTLE` object.
- `manager` (string|nil): hexadecimal memory address of `REINFORCEMENTS_MANAGER`.
- `cap` (integer|nil): active maximum units per army in battle.
- `size` (integer|nil): number of reinforcing armies currently queued.
@function GetBattleInfo
@treturn table|nil table containing battle state, or nil when not in a tactical battle
@usage
-- Example returned table:
-- {
--     ["battle"] = "0x2A4F8900",
--     ["manager"] = "0x2A4F8B40",
--     ["cap"] = 40,
--     ["size"] = 2
-- }

local info = twdll.battle.GetBattleInfo()
if info then
    if info.size and info.size > 0 then
        -- Reinforcements are queued to enter the battlefield
    end
end
*/
static int GetBattleInfo(lua_State* L) {
    if (!g_battle) {
        l_pushnil(L);
        return 1;
    }

    char buf[20];
    l_createtable(L, 0, 4);

    snprintf(buf, sizeof(buf), "0x%08X", static_cast<unsigned int>(reinterpret_cast<uintptr_t>(g_battle)));
    l_pushstring(L, buf);
    l_setfield(L, -2, "battle");

    TW_ReinforcementsManager* mgr = g_battle->m_reinforcements_manager;
    if (mgr) {
        snprintf(buf, sizeof(buf), "0x%08X", static_cast<unsigned int>(reinterpret_cast<uintptr_t>(mgr)));
        l_pushstring(L, buf);
        l_setfield(L, -2, "manager");

        l_pushinteger(L, mgr->m_max_num_units_per_army);
        l_setfield(L, -2, "cap");

        l_pushinteger(L, mgr->m_reinforcements.m_size);
        l_setfield(L, -2, "size");
    } else {
        l_pushnil(L);
        l_setfield(L, -2, "manager");
        l_pushnil(L);
        l_setfield(L, -2, "cap");
        l_pushnil(L);
        l_setfield(L, -2, "size");
    }
    return 1;
}

/***
Updates health bars on unit cards and 3D banners in real time for 1-man units (SMEs, monsters, single heroes) based on remaining hit points.

@function EnableSmeHealthBars
@tparam[opt=true] boolean enabled whether to enable (true) or disable (false)
@treturn boolean true on success, false otherwise
@usage
-- In battle_scripted.lua:
local twdll = package.loadlib("twdll", "luaopen_twdll")()
twdll.battle.EnableSmeHealthBars(true)
*/
static int EnableSmeHealthBars(lua_State* L) {
    bool enable = true;
    if (l_type(L, 1) != LUA_TNONE && l_type(L, 1) != LUA_TNIL) {
        enable = l_tobool(L, 1);
    }
    g_sme_health_bars = enable;
    const bool ok = sync_card_hooks();
    if (enable && !ok) g_sme_health_bars = false;
    l_pushboolean(L, (ok || !enable) ? 1 : 0);
    return 1;
}

/***
Makes the health bar on battle unit cards show the unit's remaining hit points instead of
the share of men still alive. The number on the card (men, or artillery pieces) is unchanged.

The bar is the unit's hit points as a share of the unit at full strength: the living men's
hit points over their full hit points, times living men over full unit size, plus the
artillery pieces' hit points for artillery units. Wounded men lower the bar as well as dead
ones; a unit that starts the battle under strength starts below a full bar, as before. Mount
hit points are not counted (the game's own hit-point bar leaves them out too). The bar's
colour and its "Health" tooltip percentage follow the new value. The health bar on the unit's
flag (the unit_ID banner, which showed men alive over full unit size) gets the same value, so
the flag and the card always agree.

Display only: nothing in the battle simulation changes, so it is safe in multiplayer.
While the battle model is busy on the simulation thread the card keeps the value it shows.
The hook is removed when the last Lua state using twdll closes.
@function EnableUnitCardHitPoints
@tparam[opt=true] boolean enabled true to show hit points, false for the vanilla men bar
@treturn boolean|nil true when the requested state is in place, false if the hook could not
be installed, nil if the needed game functions were not found
@usage
-- In battle_scripted.lua:
local twdll = package.loadlib("twdll", "luaopen_twdll")()
twdll.battle.EnableUnitCardHitPoints(true)
*/
static int EnableUnitCardHitPoints(lua_State* L) {
    bool enable = true;
    if (l_type(L, 1) != LUA_TNONE && l_type(L, 1) != LUA_TNIL) {
        enable = l_tobool(L, 1);
    }
    if (enable && (!g_update_card_info_addr || !g_battle_health_bar_on_update_pulse_addr || !g_battle_health_bar_set_values_addr || !g_unit_calc_engine_hit_points_addr)) {
        Log("[twdll] EnableUnitCardHitPoints: game functions not found - vanilla unit card bars kept");
        l_pushnil(L);
        return 1;
    }
    g_unit_card_hit_points = enable;
    const bool ok = sync_card_hooks();
    if (enable && !ok) g_unit_card_hit_points = false;
    Log("[twdll] EnableUnitCardHitPoints(%d): unit card bars show %s", enable ? 1 : 0,
        g_unit_card_hit_points ? "hit points" : "men alive (vanilla)");
    l_pushboolean(L, (ok || !enable) ? 1 : 0);
    return 1;
}

/***
Makes the men killed around a destroyed wall or tower piece follow Thrones of Britannia instead
of Attila. When a piece is destroyed (by siege weapons, or a tower collapsing after its capture
point is taken), the game kills men nearby. ToB changed three things in that code, and this
applies them: a fort tower piece kills nobody when it collapses (on capture or under artillery);
for wall pieces, men standing on a fort wall farther than 7 m from the piece only stumble
(Attila: 10 m), and the kill area is the outline of the piece as it stood instead of the
destruction level it falls to. Around wall pieces, men on the piece itself (90 % chance) and men
on the ground within 16.5 m still die, as in both games.

Changes the battle simulation: in multiplayer every player must use the same setting.
Restored when the last Lua state using twdll closes.
@function EnableToBCollapseKillZone
@tparam[opt=true] boolean enabled true for ToB's rules, false for Attila's
@treturn boolean|nil true when the requested state is in place, false if patching failed, nil if
the code was not found in this game build
@usage
-- In battle_scripted.lua:
twdll.battle.EnableToBCollapseKillZone(true)
*/
static int EnableToBCollapseKillZone(lua_State* L) {
    bool enable = true;
    if (l_type(L, 1) != LUA_TNONE && l_type(L, 1) != LUA_TNIL) {
        enable = l_tobool(L, 1);
    }
    if (!g_killzone_outline_index_addr || !g_killzone_wall_radius_addr || !g_killzone_call_addr) {
        Log("[twdll] EnableToBCollapseKillZone: code not found - Attila kill zone kept");
        l_pushnil(L);
        return 1;
    }
    bool ok = true;
    if (enable) {
        ok = install_tob_killzone();
        Log("[twdll] EnableToBCollapseKillZone: %s", ok ? "ToB rules (7 m wall radius, standing outline, towers do not kill)" : "patch failed - Attila kill zone kept");
    } else {
        remove_tob_killzone();
    }
    l_pushboolean(L, ok ? 1 : 0);
    return 1;
}

/***
Makes battle map buildings take the scale stored with them in the map's building list. The game
reads each building's scale from the map but always draws and places buildings at their model's
size; with this on, a building is stretched by its x, y and z scale (along its own axes). Its
collision, the camera's collision and units' paths follow the scaled shape. Buildings at scale 1
are unchanged. Keep every axis positive: a negative scale mirrors the building, and the game
draws a mirrored model inside out.

Lite buildings (the simpler ones the game makes outside the playable area) are scaled too. Far
buildings, from the tile's outfield list, have no scale and keep their model's size.

Changes the battle simulation (collision and paths): in multiplayer every player must use the same
setting. Must be enabled before the battle loads (battle_scripted.lua load time).
Restored when the last Lua state using twdll closes.
@function EnableBuildingScale
@tparam[opt=true] boolean enabled true to apply the map's building scales, false for the game's
behaviour
@treturn boolean|nil true when the requested state is in place, false if patching failed, nil if
the code was not found in this game build
@usage
-- In battle_scripted.lua:
twdll.battle.EnableBuildingScale(true)
*/
static int EnableBuildingScale(lua_State* L) {
    bool enable = true;
    if (l_type(L, 1) != LUA_TNONE && l_type(L, 1) != LUA_TNIL) enable = l_tobool(L, 1);
    if (!building_scale_available()) {
        Log("[twdll] EnableBuildingScale: code not found - buildings keep their size");
        l_pushnil(L);
        return 1;
    }
    bool ok = true;
    if (enable) {
        ok = install_building_scale();
        Log("[twdll] EnableBuildingScale: %s", ok ? "on" : "patch failed - buildings keep their size");
    } else {
        remove_building_scale();
        Log("[twdll] EnableBuildingScale: off");
    }
    l_pushboolean(L, ok ? 1 : 0);
    return 1;
}

/***
Sets the size of the far-distance sprites of every unit, mount or creature on one skeleton.

Far away the game draws models as flat sprites it renders when a battle starts. It does not measure
the models: it uses one fixed size each for men, mounts and elephants, and expects the skeleton's first
bone to be at the hips. A custom skeleton whose first bone is on the ground gets sprites that float, and a
model larger than the fixed size gets sprites with pieces of other sprites in them. Give such a skeleton
a box that holds the whole model, with its rider if it has one, when it stands, walks, runs, charges and
lies dead (the only animations sprites have). Leave about 1.5 sprite pixels free below the lowest point
(a sprite is 32 pixels high), or the feet show at the top of other sprites. The ground stays at height 0:
a lower bottom does not lift the sprite.

Only skeletons set here change. The sprite's resolution does not: a larger box means a coarser sprite.
Set the boxes when battle_scripted.lua loads, before the sprites are made. Display only, safe in
multiplayer. Cleared when the last Lua state using twdll closes.
@function SetImposterBox
@tparam string skeleton skeleton name as in the animation fragment's skeleton_type, in lower case
@tparam ?number half_size half the box's width and length in metres (centred on the first bone); nil
removes the skeleton's box
@tparam[opt=-0.1] number bottom bottom of the box in metres above the ground, usually negative
@tparam number top top of the box in metres above the ground
@treturn boolean|nil true when the box is set or removed, false if the values are wrong, there is no
room (32 skeletons) or hooking failed, nil if the code was not found in this game build
@usage
-- In battle_scripted.lua: a 16 m tall, 17 m long war beast, and a wolf with a rider
twdll.battle.SetImposterBox("heavyquadruped03", 11.7, -3.2, 16.7)
twdll.battle.SetImposterBox("wolf01_s13", 2.35, -0.3, 3.0)
*/
static int SetImposterBox(lua_State* L) {
    const char* skeleton = l_checkstring(L, 1);
    if (!imposter_boxes_available()) {
        Log("[twdll] SetImposterBox: code not found - the game's sprite sizes");
        l_pushnil(L);
        return 1;
    }
    if (l_type(L, 2) == LUA_TNONE || l_type(L, 2) == LUA_TNIL) {
        clear_imposter_box(skeleton);
        l_pushboolean(L, 1);
        return 1;
    }
    const float half_size = static_cast<float>(l_tonumber(L, 2));
    const float bottom = l_type(L, 3) == LUA_TNUMBER ? static_cast<float>(l_tonumber(L, 3)) : -0.1f;
    const float top = static_cast<float>(l_tonumber(L, 4));
    // Written so that NaN fails too
    if (!(half_size > 0.0f && half_size < 100.0f && bottom > -100.0f && top < 100.0f && top > bottom)) {
        Log("[twdll] SetImposterBox: '%s': wrong size (half size %.2f, height %.2f..%.2f)", skeleton, half_size, bottom, top);
        l_pushboolean(L, 0);
        return 1;
    }
    l_pushboolean(L, set_imposter_box(skeleton, half_size, bottom, top) ? 1 : 0);
    return 1;
}

/***
Keeps elephants and other mounts visible at a distance while they attack.

Far away the game draws units as flat sprites, which exist only for standing, moving, charging and dead
units. It shows a unit in most other animations as standing, but forgets the attack animations only
elephant-like mounts have (MOUNT_ATTACK_1 to 5, and ATTACK_OBSTACLE_1 to 5): the mount disappeared until the
animation ended. While enabled it is shown standing. Display only, safe in multiplayer. Removed when the
last Lua state using twdll closes.
@function EnableMountAttackSprites
@tparam[opt=true] boolean enabled false to go back to the game's behaviour
@treturn boolean|nil true on success, false if hooking failed, nil if the code was not found in this game build
@usage twdll.battle.EnableMountAttackSprites()
*/
static int EnableMountAttackSprites(lua_State* L) {
    const int t = l_type(L, 1);
    const bool enabled = t == LUA_TNONE || t == LUA_TNIL || l_tobool(L, 1);
    if (!mount_attack_sprites_available()) {
        Log("[twdll] EnableMountAttackSprites: code not found - attacking elephants have no sprite");
        l_pushnil(L);
        return 1;
    }
    bool ok = true;
    if (enabled) ok = install_mount_attack_sprites();
    else remove_mount_attack_sprites();
    l_pushboolean(L, ok ? 1 : 0);
    return 1;
}

// ---- Guard mode toggle ------------------------------------------------------------------
// Attila ships the whole guard mode feature of Thrones of Britannia ("defend", unit behaviour 0:
// a unit holds its position and does not attack enemies it was not ordered to attack; the button
// icon ui/battle ui/ability_icons/defend.png and the text "Toggle Guard Mode" exist) but hides it:
//  * UNIT::attack_behaviour_states_update, at the end of every unit's set-up, clears the allowed bit
//    of behaviour 0, so the ability panel (BattleUISpecialAbilityManager::UpdateAbilities ->
//    UnitsHaveBehaviour -> can_use_behaviour_this_battle) never builds the button; and
//  * the same function sets the current bit of behaviour 0 on at every call, so guard mode is
//    permanently on, and a toggle would be undone by the next call (convert, dismount, ...).
// While enabled: is_behaviour_allowed(0) is true for every unit that is not a ship group, and the
// state update keeps the player's choice (it saves the current bit before the call and puts it back
// unless the update is a reset, where the bit gets the default). The click itself needs no change:
// it already runs UseSpecialAbility -> IssueSpecialOrder -> BATTLE_ORDERS::IssueOrder ->
// BCQ_MULTIPLE_SELECTION_UNIT_BEHAVIOUR_TOGGLE -> UNIT::issue_order_change_behaviour, which sets or
// clears the bit in the current states.
namespace {
constexpr uint32_t kGuardAllowedOffset = 0x1fe0;     // UNIT::m_allowed_behaviours
constexpr uint32_t kGuardCurrentOffset = 0x1fe4;     // UNIT::m_current_behaviour_states
constexpr uintptr_t kUnitShipsOffset   = 0x104;      // UNIT::m_ship_entities.m_size

typedef void(__thiscall* t_states_update)(void* self, bool reset_choices);
typedef bool(__thiscall* t_is_behaviour_allowed)(void* self, int behaviour);
t_states_update       orig_states_update = nullptr;
t_is_behaviour_allowed orig_is_behaviour_allowed = nullptr;
uintptr_t             g_guard_states_hook_addr = 0;
uintptr_t             g_guard_allowed_hook_addr = 0;
bool                  g_guard_default_on = true;

void __fastcall HookedStatesUpdate(void* self, void* /*edx*/, bool reset_choices) {
    uint32_t* current = reinterpret_cast<uint32_t*>(reinterpret_cast<uint8_t*>(self) + kGuardCurrentOffset);
    const uint32_t before = *current & 1u;
    orig_states_update(self, reset_choices);
    if (reset_choices) {
        *current = g_guard_default_on ? (*current | 1u) : (*current & ~1u);
    } else {
        *current = (*current & ~1u) | before;
    }
}

bool __fastcall HookedIsBehaviourAllowed(void* self, void* /*edx*/, int behaviour) {
    if (behaviour == 0) {
        return *reinterpret_cast<uint32_t*>(reinterpret_cast<uint8_t*>(self) + kUnitShipsOffset) == 0;
    }
    return orig_is_behaviour_allowed(self, behaviour);
}

typedef bool(__thiscall* t_should_pursue_enemy)(void* self, bool initial_pursuit);
typedef bool(__thiscall* t_should_intercept_target)(void* self);
typedef void*(__thiscall* t_missile_state_eval)(void* state, void* fsm);
t_should_pursue_enemy     orig_should_pursue_enemy = nullptr;
t_should_intercept_target orig_should_intercept_target = nullptr;
t_missile_state_eval      orig_missile_fire_eval = nullptr;
t_missile_state_eval      orig_missile_wait_eval = nullptr;
t_missile_state_eval      orig_missile_perform_eval = nullptr;
uintptr_t                 g_guard_pursue_hook_addr = 0;
uintptr_t                 g_guard_intercept_hook_addr = 0;
uintptr_t                 g_guard_fire_eval_hook_addr = 0;
uintptr_t                 g_guard_wait_eval_hook_addr = 0;
uintptr_t                 g_guard_perform_eval_hook_addr = 0;
void*                     g_fsm_end_state = nullptr;   // &UTILITYLIB::FSM::m_end_state
const void*               g_guard_waiting_task = nullptr; // sent back to WAIT by the PERFORM hook this update
constexpr uintptr_t       kMissileTaskFsmOffset = 0x18; // SQUAD_TASK_ATTACK_UNIT_MISSILE's FSM base
constexpr uint32_t        kFireAtWillBehaviourBit = 1u << 6; // SETUP_UNIT::UNIT_BEHAVIOURS::FIRE_AT_WILL
// SQUAD_TASK_ATTACK_UNIT_MISSILE vtable slots of goto_wait_for_can_shoot_test_state (+0x70) and
// goto_cannot_shoot_state (+0x7c); both are "mov eax, &static_state; ret".
constexpr size_t          kTaskGotoWaitSlot = 0x70 / 4;
constexpr size_t          kTaskGotoCannotSlot = 0x7c / 4;

bool squad_task_unit_guarded(const TW_BattleSquadTask* task) {
    const TW_BattleUnit* unit = task->m_squad ? task->m_squad->m_unit : nullptr;
    return unit && (unit->m_current_behaviour_states & 1u) != 0;
}

bool squad_task_unit_fire_at_will(const TW_BattleSquadTask* task) {
    const TW_BattleUnit* unit = task->m_squad ? task->m_squad->m_unit : nullptr;
    return unit && (unit->m_current_behaviour_states & kFireAtWillBehaviourBit) != 0;
}

const TW_SquadTaskAttackUnitMissile* missile_task_from_fsm(void* fsm) {
    return reinterpret_cast<const TW_SquadTaskAttackUnitMissile*>(static_cast<uint8_t*>(fsm) - kMissileTaskFsmOffset);
}

// Reads the static state a goto_*_state virtual of the task returns, or nullptr if its code differs.
void* missile_task_goto_state(const void* task, size_t slot) {
    void* const* vtable = *reinterpret_cast<void* const* const*>(task);
    const uint8_t* code = static_cast<const uint8_t*>(vtable[slot]);
    if (code[0] != 0xB8 || code[5] != 0xC3) return nullptr;
    return *reinterpret_cast<void* const*>(code + 1);
}

// Thrones of Britannia: a unit in guard mode never pursues (Attila pursued regardless).
bool __fastcall HookedShouldPursueEnemy(void* self, void* /*edx*/, bool initial_pursuit) {
    if (squad_task_unit_guarded(static_cast<const TW_BattleSquadTask*>(self))) return false;
    return orig_should_pursue_enemy(self, initial_pursuit);
}

// A guarded missile unit never moves to get a shot (Medieval II). Thrones of Britannia only stopped
// it once it had fired on the order; Attila never stopped it.
bool __fastcall HookedShouldInterceptTarget(void* self, void* /*edx*/) {
    const auto* task = static_cast<const TW_SquadTaskAttackUnitMissile*>(self);
    if (squad_task_unit_guarded(&task->base)) return false;
    return orig_should_intercept_target(self);
}

// A guarded missile unit whose target goes out of reach stops shooting at it. Without this, the order
// stays in FIRE_STATE (the intercept check above keeps the unit in place) and the men keep loosing at
// a target they can no longer reach, as units on walls (which cannot intercept) already did in
// vanilla. With fire at will off the unit goes back to waiting for a can-shoot test, which keeps it
// in place and resumes firing when the target is back in reach (see the PERFORM hook); with fire at
// will on the order ends and the unit picks a target it can reach.
void* __fastcall HookedMissileFireEval(void* state, void* /*edx*/, void* fsm) {
    if (fsm && g_fsm_end_state) {
        const auto* task = missile_task_from_fsm(fsm);
        const bool out_of_reach = task->m_los_blocked ||
                                  (task->m_can_shoot_target_performed && !task->m_can_shoot_target);
        if (out_of_reach && squad_task_unit_guarded(&task->base)) {
            if (g_guard_perform_eval_hook_addr && !squad_task_unit_fire_at_will(&task->base)) {
                if (void* wait = missile_task_goto_state(task, kTaskGotoWaitSlot)) return wait;
            }
            return g_fsm_end_state;
        }
    }
    return orig_missile_fire_eval(state, fsm);
}

// PERFORM_CAN_SHOOT_TEST_STATE ends the order (CANNOT_SHOOT_STATE) when the target cannot be shot and
// the unit does not intercept. A guarded unit keeps the order and waits in place instead, re-testing
// at the game's own can-shoot rate, when fire at will is off, or when it has not fired on this order
// yet (an order on a target out of range is kept until the target comes into range).
void* __fastcall HookedMissilePerformEval(void* state, void* /*edx*/, void* fsm) {
    void* next = orig_missile_perform_eval(state, fsm);
    if (!fsm || !next) return next;
    const auto* task = missile_task_from_fsm(fsm);
    if (!squad_task_unit_guarded(&task->base)) return next;
    if (next != missile_task_goto_state(task, kTaskGotoCannotSlot)) return next;
    if (squad_task_unit_fire_at_will(&task->base) && task->m_fired_since_last_reform) return next;
    void* wait = missile_task_goto_state(task, kTaskGotoWaitSlot);
    if (!wait) return next;
    g_guard_waiting_task = task;
    return wait;
}

// WAIT_FOR_CAN_SHOOT_TEST_STATE goes straight back to PERFORM while the unit may run its expensive
// update, so a task the PERFORM hook just sent back would test again and again within one FSM update.
// Hold it in WAIT until the next update.
void* __fastcall HookedMissileWaitEval(void* state, void* /*edx*/, void* fsm) {
    if (fsm && g_guard_waiting_task == missile_task_from_fsm(fsm)) {
        g_guard_waiting_task = nullptr;
        return nullptr;
    }
    return orig_missile_wait_eval(state, fsm);
}

// FIRE_STATE::eval_edges starts with "jne end" (0F 85 rel32 at +0x17); the target is
// "mov eax, &FSM::m_end_state" (B8 imm32). Returns that address, or nullptr if the code differs.
void* find_fsm_end_state(uintptr_t fire_eval) {
    const uint8_t* code = reinterpret_cast<const uint8_t*>(fire_eval);
    if (code[0x17] != 0x0F || code[0x18] != 0x85) return nullptr;
    const int32_t rel = *reinterpret_cast<const int32_t*>(code + 0x19);
    const uint8_t* target = code + 0x1D + rel;
    if (target[0] != 0xB8) return nullptr;
    return *reinterpret_cast<void* const*>(target + 1);
}

void remove_one_guard_hook(uintptr_t& addr) {
    if (!addr) return;
    MH_DisableHook(reinterpret_cast<void*>(addr));
    MH_RemoveHook(reinterpret_cast<void*>(addr));
    addr = 0;
}

bool create_guard_hook(uintptr_t target, void* detour, void** original, const char* name) {
    MH_STATUS mhs = MH_CreateHook(reinterpret_cast<void*>(target), detour, original);
    if (mhs != MH_OK) {
        Log("[twdll] EnableGuardModeToggle: MH_CreateHook (%s) failed (%d)", name, mhs);
        *original = nullptr;
        return false;
    }
    mhs = MH_EnableHook(reinterpret_cast<void*>(target));
    if (mhs != MH_OK) {
        Log("[twdll] EnableGuardModeToggle: MH_EnableHook (%s) failed (%d)", name, mhs);
        MH_RemoveHook(reinterpret_cast<void*>(target));
        *original = nullptr;
        return false;
    }
    return true;
}

void remove_guard_hooks() {
    remove_one_guard_hook(g_guard_pursue_hook_addr);
    remove_one_guard_hook(g_guard_intercept_hook_addr);
    remove_one_guard_hook(g_guard_fire_eval_hook_addr);
    remove_one_guard_hook(g_guard_perform_eval_hook_addr);
    remove_one_guard_hook(g_guard_wait_eval_hook_addr);
    orig_should_pursue_enemy = nullptr;
    orig_should_intercept_target = nullptr;
    orig_missile_fire_eval = nullptr;
    orig_missile_perform_eval = nullptr;
    orig_missile_wait_eval = nullptr;
    g_guard_waiting_task = nullptr;
    if (g_guard_states_hook_addr) {
        MH_DisableHook(reinterpret_cast<void*>(g_guard_states_hook_addr));
        MH_RemoveHook(reinterpret_cast<void*>(g_guard_states_hook_addr));
        g_guard_states_hook_addr = 0;
    }
    if (g_guard_allowed_hook_addr) {
        MH_DisableHook(reinterpret_cast<void*>(g_guard_allowed_hook_addr));
        MH_RemoveHook(reinterpret_cast<void*>(g_guard_allowed_hook_addr));
        g_guard_allowed_hook_addr = 0;
        Log("[twdll] EnableGuardModeToggle: guard mode button hidden again (vanilla)");
    }
    orig_states_update = nullptr;
    orig_is_behaviour_allowed = nullptr;
}

bool install_guard_hooks() {
    if (g_guard_states_hook_addr && g_guard_allowed_hook_addr) return true;
    remove_guard_hooks();
    if (!create_guard_hook(g_unit_behaviour_states_update_addr, reinterpret_cast<void*>(HookedStatesUpdate),
                           reinterpret_cast<void**>(&orig_states_update), "attack_behaviour_states_update")) return false;
    g_guard_states_hook_addr = g_unit_behaviour_states_update_addr;
    if (!create_guard_hook(g_unit_is_behaviour_allowed_addr, reinterpret_cast<void*>(HookedIsBehaviourAllowed),
                           reinterpret_cast<void**>(&orig_is_behaviour_allowed), "is_behaviour_allowed")) {
        remove_guard_hooks();
        return false;
    }
    g_guard_allowed_hook_addr = g_unit_is_behaviour_allowed_addr;
    // Thrones of Britannia's guard checks; if a signature is missing the button still works,
    // without that check.
    if (g_squad_melee_should_pursue_addr) {
        if (!create_guard_hook(g_squad_melee_should_pursue_addr, reinterpret_cast<void*>(HookedShouldPursueEnemy),
                               reinterpret_cast<void**>(&orig_should_pursue_enemy), "should_pursue_enemy")) {
            remove_guard_hooks();
            return false;
        }
        g_guard_pursue_hook_addr = g_squad_melee_should_pursue_addr;
    } else {
        Log("[twdll] EnableGuardModeToggle: should_pursue_enemy not found - guarded units still pursue");
    }
    if (g_squad_missile_should_intercept_addr) {
        if (!create_guard_hook(g_squad_missile_should_intercept_addr, reinterpret_cast<void*>(HookedShouldInterceptTarget),
                               reinterpret_cast<void**>(&orig_should_intercept_target), "should_intercept_target")) {
            remove_guard_hooks();
            return false;
        }
        g_guard_intercept_hook_addr = g_squad_missile_should_intercept_addr;
    } else {
        Log("[twdll] EnableGuardModeToggle: should_intercept_target not found - guarded missile units still advance");
    }
    // Waiting in place for an out-of-reach target needs both the WAIT and the PERFORM hook.
    if (g_squad_missile_wait_eval_addr && g_squad_missile_perform_eval_addr) {
        if (!create_guard_hook(g_squad_missile_wait_eval_addr, reinterpret_cast<void*>(HookedMissileWaitEval),
                               reinterpret_cast<void**>(&orig_missile_wait_eval), "missile WAIT_FOR_CAN_SHOOT_TEST_STATE")) {
            remove_guard_hooks();
            return false;
        }
        g_guard_wait_eval_hook_addr = g_squad_missile_wait_eval_addr;
        if (!create_guard_hook(g_squad_missile_perform_eval_addr, reinterpret_cast<void*>(HookedMissilePerformEval),
                               reinterpret_cast<void**>(&orig_missile_perform_eval), "missile PERFORM_CAN_SHOOT_TEST_STATE")) {
            remove_guard_hooks();
            return false;
        }
        g_guard_perform_eval_hook_addr = g_squad_missile_perform_eval_addr;
    } else {
        Log("[twdll] EnableGuardModeToggle: missile can-shoot test states not found - guarded missile units drop targets out of reach");
    }
    g_fsm_end_state = g_squad_missile_fire_eval_addr ? find_fsm_end_state(g_squad_missile_fire_eval_addr) : nullptr;
    if (g_fsm_end_state) {
        if (!create_guard_hook(g_squad_missile_fire_eval_addr, reinterpret_cast<void*>(HookedMissileFireEval),
                               reinterpret_cast<void**>(&orig_missile_fire_eval), "missile FIRE_STATE")) {
            remove_guard_hooks();
            return false;
        }
        g_guard_fire_eval_hook_addr = g_squad_missile_fire_eval_addr;
    } else {
        Log("[twdll] EnableGuardModeToggle: missile FIRE_STATE not found - guarded missile units keep firing at targets out of reach");
    }
    return true;
}
} // namespace

/***
Shows the "Toggle Guard Mode" button in battles and lets the player switch it. Attila contains
Thrones of Britannia's guard mode (unit behaviour "defend": the unit holds its position and does
not attack enemies it was not ordered to attack) but hides the button and keeps it switched on for
every unit. While enabled, the button is built for any selection that has no ship group, and
turning it off stays off (the game switched it back on at every dismount, conversion and similar
update).

Attila's own guard check only stops a unit attacking routing enemies near it that are not its
target. While enabled, guard mode also does what it does in Thrones of Britannia: a guarded unit
does not pursue an enemy that routs. A guarded missile unit goes further than Thrones of Britannia
(which only stopped it moving once it had fired on the order) and behaves as in Medieval II: it never
moves to get a shot, and it never shoots on at a target out of range or out of sight (Attila kept
units that cannot move, such as units on walls, firing). With fire at will off it keeps the target,
waits in place and fires again when the target comes back into reach; an attack order on a target
out of range is kept the same way. With fire at will on it waits for a target ordered out of range
until it has fired on it; when the target then goes out of reach the order ends and the unit picks
a target in range.

The default state of a new unit is on, as in vanilla Attila; pass `default_on = false` for
Thrones of Britannia's default (off).

Call it in the battle Lua state; units that already exist keep their current state. Changes the
battle simulation: in multiplayer every player must use the same setting. Restored when the last
Lua state using twdll closes.
@function EnableGuardModeToggle
@tparam[opt=true] boolean enabled true to show the button, false for vanilla
@tparam[opt=true] boolean default_on state of a unit when it is created or reset
@treturn boolean|nil true when the requested state is in place, false if hooking failed, nil if
the code was not found in this game build
@usage
-- In battle_scripted.lua:
twdll.battle.EnableGuardModeToggle(true, true)
*/
static int EnableGuardModeToggle(lua_State* L) {
    bool enable = true;
    if (l_type(L, 1) != LUA_TNONE && l_type(L, 1) != LUA_TNIL) enable = l_tobool(L, 1);
    if (l_type(L, 2) != LUA_TNONE && l_type(L, 2) != LUA_TNIL) g_guard_default_on = l_tobool(L, 2);
    if (!g_unit_behaviour_states_update_addr || !g_unit_is_behaviour_allowed_addr) {
        Log("[twdll] EnableGuardModeToggle: code not found - guard mode button stays hidden");
        l_pushnil(L);
        return 1;
    }
    bool ok = true;
    if (enable) {
        ok = install_guard_hooks();
        Log("[twdll] EnableGuardModeToggle: %s (new units start %s)",
            ok ? "button shown" : "hooking failed - vanilla kept", g_guard_default_on ? "on" : "off");
    } else {
        remove_guard_hooks();
    }
    l_pushboolean(L, ok ? 1 : 0);
    return 1;
}

extern const luaL_Reg battle_functions[] = {
    {"EnableGuardModeToggle", EnableGuardModeToggle},
    {"GetBattleInfo",        GetBattleInfo},
    {"EnableSmeHealthBars",  EnableSmeHealthBars},
    {"EnableUnitCardHitPoints", EnableUnitCardHitPoints},
    {"EnableToBCollapseKillZone", EnableToBCollapseKillZone},
    {"EnableBuildingScale",       EnableBuildingScale},
    {"SetImposterBox",            SetImposterBox},
    {"EnableMountAttackSprites",  EnableMountAttackSprites},
    {nullptr, nullptr}
};
