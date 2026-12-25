/// @module twdll.world
/// Campaign world singleton and world-level modifiers for Total War: Attila.
#include "../common/tw.h"
#include "../common/campaign_hooks.h"
#include "game_api.h"
#include "tw_types.h"
#include "../common/signature_scanner.h"
#include <MinHook.h>
#include <intrin.h>

#include "../common/runtime.h"

#include <windows.h>
#include <cstdio>
#include <cstring>
#include <string>

using twdll::TW_World;

static TW_World* g_world = nullptr;
static void* orig_world_ctor = nullptr;
static uintptr_t world_ctor_addr = 0;
static int g_orig_max_units_army = -1;
static int g_orig_max_units_navy = -1;
static int g_orig_max_traits     = -1;


static void LogWorldHook(void* ptr) {
    g_world = static_cast<TW_World*>(ptr);
    Log("[twdll] WORLD ctor hooked — g_world = 0x%08X", reinterpret_cast<uintptr_t>(ptr));
}

__declspec(naked) static void HookedWorldCtor() {
    __asm {
        pushad
        push ecx
        call LogWorldHook
        add esp, 4
        popad
        jmp dword ptr [orig_world_ctor]
    }
}

void install_world_hook(uintptr_t base, size_t size) {
    // ---- Explicit, non‑abstracted hook installation -------------------------
    const char* anchor = "FACTION_ARRAY";
    const char* label  = "WORLD";

    Log("[twdll] Processing anchor '%s' for %s ctor", anchor, label);

    uintptr_t str_addr = Scanner::FindString(base, size, anchor);
    if (!str_addr) {
        Log("[twdll] [%s] anchor string not found", label);
        return;
    }

    uintptr_t push_addr = Scanner::FindPushRef(base, size, str_addr);
    if (!push_addr) {
        Log("[twdll] [%s] push ref not found", label);
        return;
    }

    uintptr_t ctor_addr = Scanner::FindPrologue(push_addr);
    if (!ctor_addr) {
        Log("[twdll] [%s] prologue not found", label);
        return;
    }

    MH_STATUS mhs = MH_CreateHook(reinterpret_cast<void*>(ctor_addr),
                                   reinterpret_cast<void*>(HookedWorldCtor),
                                   reinterpret_cast<void**>(&orig_world_ctor));
    if (mhs == MH_OK) {
        world_ctor_addr = ctor_addr;
    }
    if (mhs != MH_OK) {
        Log("[twdll] [%s] MH_CreateHook failed (%d)", label, mhs);
        return;
    }

    mhs = MH_EnableHook(reinterpret_cast<void*>(ctor_addr));
    if (mhs != MH_OK) {
        Log("[twdll] [%s] MH_EnableHook failed (%d)", label, mhs);
        return;
    }

    Log("[twdll] [%s] hook installed OK", label);
    // ------------------------------------------------------------------------
}

/***
Returns the memory address of the WORLD singleton as a hexadecimal string.
@function GetMemoryAddress
@treturn string|nil memory address (e.g. "0x12345678"), or nil if not yet initialised
@usage
local addr = twdll.world.GetMemoryAddress()
*/
static int GetMemoryAddress(lua_State* L) {
    if (!g_world) { l_pushnil(L); return 1; }
    char buf[20];
    snprintf(buf, sizeof(buf), "0x%08X", reinterpret_cast<unsigned int>(g_world));
    l_pushstring(L, buf);
    return 1;
}

static twdll::GlobalGetter<int, TW_World> FactionCount{&TW_World::faction_count, &g_world};

/***
Gets the total number of factions existing in the current campaign world.
@function GetFactionCount
@treturn integer|nil number of factions, or nil if not yet initialised
@usage
local total_factions = twdll.world.GetFactionCount()
*/
static int GetFactionCount(lua_State* L) { return FactionCount.get(L); }

/***
Gets the maximum number of units allowed per land army (vanilla default: 20).
@function GetMaxUnitsInArmy
@treturn integer maximum unit count
@usage
local max_army_units = twdll.world.GetMaxUnitsInArmy()
*/
static int GetMaxUnitsInArmy(lua_State* L) {
    int* p = get_max_units_in_army();
    if (p) {
        l_pushinteger(L, *p);
        return 1;
    }
    l_pushnil(L);
    return 1;
}

/***
Sets the maximum number of units allowed per land army.
Affects recruitment limits, army stacking, and UI capacity.
Pass no arguments or `nil` to restore the vanilla engine default (20).
@function SetMaxUnitsInArmy
@tparam[opt] integer val new maximum unit count (e.g. 40), or omit/nil to restore the default
@usage
-- Allow up to 40 units per land army:
twdll.world.SetMaxUnitsInArmy(40)

-- Restore vanilla default (20):
twdll.world.SetMaxUnitsInArmy()
*/
static int SetMaxUnitsInArmy(lua_State* L) {
    int* p = get_max_units_in_army();
    if (!p) return 0;
    if (g_orig_max_units_army == -1) {
        g_orig_max_units_army = *p;
    }
    int val = g_orig_max_units_army;
    if (l_type(L, 1) > LUA_TNIL) {
        val = static_cast<int>(l_tointeger(L, 1));
        if (val < 1) val = 1;
    }
    *p = val;
    Log("[twdll] SetMaxUnitsInArmy: %d", val);
    return 0;
}

/***
Gets the maximum number of units allowed per naval fleet (vanilla default: 20).
@function GetMaxUnitsInNavy
@treturn integer maximum unit count
@usage
local max_navy_units = twdll.world.GetMaxUnitsInNavy()
*/
static int GetMaxUnitsInNavy(lua_State* L) {
    int* p = get_max_units_in_navy();
    if (p) {
        l_pushinteger(L, *p);
        return 1;
    }
    l_pushnil(L);
    return 1;
}

/***
Sets the maximum number of units allowed per naval fleet.
Affects naval recruitment limits and fleet stacking.
Pass no arguments or `nil` to restore the vanilla engine default (20).
@function SetMaxUnitsInNavy
@tparam[opt] integer val new maximum unit count (e.g. 30), or omit/nil to restore the default
@usage
-- Allow up to 30 ships per naval fleet:
twdll.world.SetMaxUnitsInNavy(30)

-- Restore vanilla default (20):
twdll.world.SetMaxUnitsInNavy()
*/
static int SetMaxUnitsInNavy(lua_State* L) {
    int* p = get_max_units_in_navy();
    if (!p) return 0;
    if (g_orig_max_units_navy == -1) {
        g_orig_max_units_navy = *p;
    }
    int val = g_orig_max_units_navy;
    if (l_type(L, 1) > LUA_TNIL) {
        val = static_cast<int>(l_tointeger(L, 1));
        if (val < 1) val = 1;
    }
    *p = val;
    Log("[twdll] SetMaxUnitsInNavy: %d", val);
    return 0;
}

namespace {
constexpr size_t  kReinfCapInsnLen = 6;
constexpr uint8_t kReinfCapOrig[6] = {0x8B, 0x80, 0x3C, 0x01, 0x00, 0x00};
} // namespace

// Updates or restores the reinforcement cap instruction in REINFORCEMENTS_MANAGER.
bool set_reinforcement_cap(bool restore_default, uint32_t max_units) {
    if (!g_reinf_cap_insn_addr) {
        Log("[twdll] set_reinforcement_cap: signature not resolved");
        return false;
    }
    uint8_t* p = reinterpret_cast<uint8_t*>(g_reinf_cap_insn_addr);

    uint8_t cur[kReinfCapInsnLen];
    memcpy(cur, p, sizeof(cur));
    const bool is_orig  = memcmp(cur, kReinfCapOrig, sizeof(cur)) == 0;
    const bool is_patch = cur[0] == 0xB8 && cur[kReinfCapInsnLen - 1] == 0x90;
    if (!is_orig && !is_patch) {
        Log("[twdll] set_reinforcement_cap: unexpected bytes at 0x%08X - skipping",
            static_cast<unsigned int>(g_reinf_cap_insn_addr));
        return false;
    }

    uint8_t dst[kReinfCapInsnLen];
    if (restore_default) {
        memcpy(dst, kReinfCapOrig, sizeof(dst));           // restore original
    } else {
        dst[0] = 0xB8;                                     // mov eax, imm32
        memcpy(dst + 1, &max_units, sizeof(max_units));
        dst[5] = 0x90;                                     // nop padding
    }
    if (memcmp(cur, dst, sizeof(dst)) == 0)
        return true; // already in the requested state

    DWORD old_protect = 0;
    if (!VirtualProtect(p, sizeof(dst), PAGE_EXECUTE_READWRITE, &old_protect)) {
        Log("[twdll] set_reinforcement_cap: VirtualProtect failed (%lu)", GetLastError());
        return false;
    }
    memcpy(p, dst, sizeof(dst));
    VirtualProtect(p, sizeof(dst), old_protect, &old_protect);
    Log("[twdll] set_reinforcement_cap: %s (max units = %u)",
        restore_default ? "restored" : "patched", max_units);
    return true;
}

/***
Sets the reinforcement cap (maximum concurrent units per army in tactical battles) for battles started
after this call. Pass no arguments or `nil` to restore the vanilla engine default.
Any value `>= 0` is applied as an absolute cap.
@function SetReinforcementCap
@tparam[opt] integer max_units new cap value (e.g. 40, 80), or omit/nil to restore the default
@usage
-- Allow up to 40 reinforcement units simultaneously in tactical battle:
twdll.world.SetReinforcementCap(40)

-- Restore vanilla behavior:
twdll.world.SetReinforcementCap()
*/
static int SetReinforcementCap(lua_State* L) {
    if (l_type(L, 1) == LUA_TNIL || l_type(L, 1) == LUA_TNONE) {
        set_reinforcement_cap(true, 0);
        return 0;
    }
    int v = static_cast<int>(l_tointeger(L, 1));
    if (v < 0) {
        set_reinforcement_cap(true, 0);
    } else {
        set_reinforcement_cap(false, static_cast<uint32_t>(v));
    }
    return 0;
}

/***
Returns the currently applied reinforcement cap override, or nil if the game default is in effect.
@function GetReinforcementCap
@treturn integer|nil current cap value, or nil if default
@usage
local cap = twdll.world.GetReinforcementCap()
if cap then
    -- An override is currently active
end
*/
static int GetReinforcementCap(lua_State* L) {
    if (!g_reinf_cap_insn_addr) { l_pushnil(L); return 1; }
    const uint8_t* p = reinterpret_cast<const uint8_t*>(g_reinf_cap_insn_addr);
    if (p[0] == 0xB8 && p[kReinfCapInsnLen - 1] == 0x90) {
        int v;
        memcpy(&v, p + 1, sizeof(v));
        l_pushinteger(L, v);
        return 1;
    }
    l_pushnil(L);
    return 1;
}

/***
Gets the maximum number of traits a character can hold simultaneously (vanilla default is 10).
@function GetMaxTraits
@treturn integer maximum trait count
@usage
local max_traits = twdll.world.GetMaxTraits()
*/
static int GetMaxTraits(lua_State* L) {
    auto* tweaker = find_engine_tweaker("max_traits", 10);
    if (tweaker) {
        l_pushinteger(L, static_cast<lua_Integer>(tweaker->raw_value()));
        return 1;
    }
    l_pushnil(L);
    return 1;
}

/***
Sets the maximum number of traits a character can hold simultaneously.
Prevents new traits from being discarded when a character exceeds 10 traits.
Pass no arguments or `nil` to restore the vanilla engine default (10).
@function SetMaxTraits
@tparam[opt] integer val new maximum trait count (e.g. 20, 30, 50), or omit/nil to restore the default
@usage
-- Expand character trait limit to 30:
twdll.world.SetMaxTraits(30)

-- Restore vanilla default (10):
twdll.world.SetMaxTraits()
*/
static int SetMaxTraits(lua_State* L) {
    auto* tweaker = find_engine_tweaker("max_traits", 10);
    if (!tweaker) return 0;
    if (g_orig_max_traits == -1) {
        g_orig_max_traits = static_cast<int>(tweaker->raw_value());
    }
    int val = g_orig_max_traits;
    if (l_type(L, 1) > LUA_TNIL) {
        val = static_cast<int>(l_tointeger(L, 1));
        if (val < 1) val = 1;
    }
    tweaker->set_raw_value(static_cast<uint32_t>(val));
    Log("[twdll] SetMaxTraits: %d", val);
    return 0;
}

/***
Saves the active campaign game to disk.
@function SaveGame
@tparam string filename save game filename (with or without `.save` extension)
@treturn boolean `true` if the save succeeded, `false` otherwise
@usage
local success = twdll.world.SaveGame("my_checkpoint")
*/
static int SaveGame(lua_State* L) {
    if (!g_save_game) {
        Log("[twdll] SaveGame: save_game signature not resolved");
        l_pushboolean(L, 0);
        return 1;
    }
    if (!g_campaign_model) {
        Log("[twdll] SaveGame: campaign model not available");
        l_pushboolean(L, 0);
        return 1;
    }
    auto* cm = static_cast<twdll::TW_CampaignModel*>(g_campaign_model);
    if (!cm->m_campaign_env) {
        Log("[twdll] SaveGame: campaign env not available");
        l_pushboolean(L, 0);
        return 1;
    }
    size_t len = 0;
    const char* name = l_checklstring(L, 1, &len);
    if (!name || len == 0) {
        Log("[twdll] SaveGame: invalid filename argument");
        l_pushboolean(L, 0);
        return 1;
    }
    std::wstring wname = tw_utf8_to_wide(name, len);
    twdll::TW_CAUniString unistr{
        static_cast<uint32_t>(wname.length()),
        static_cast<uint32_t>(wname.length()),
        wname.c_str()
    };
    auto* env = static_cast<twdll::TW_CampaignEnv*>(cm->m_campaign_env);
    bool ok = g_save_game(env, &unistr, nullptr, 0, 0);
    Log("[twdll] SaveGame('%s'): result = %d", name, ok ? 1 : 0);
    l_pushboolean(L, ok ? 1 : 0);
    return 1;
}

/***
Requests the engine to load a saved game from disk at the end of the current tick.
@function LoadGame
@tparam string filename save game filename (e.g. `"my_checkpoint"` or `"tests.save"`)
@treturn boolean `true` if the load request was successfully dispatched
@usage
twdll.world.LoadGame("tests.save")
*/
static int LoadGame(lua_State* L) {
    if (!g_campaign_model) {
        Log("[twdll] LoadGame: campaign model not available");
        l_pushboolean(L, 0);
        return 1;
    }
    auto* cm = static_cast<twdll::TW_CampaignModel*>(g_campaign_model);
    if (!cm->m_campaign_env) {
        Log("[twdll] LoadGame: campaign env not available");
        l_pushboolean(L, 0);
        return 1;
    }
    size_t len = 0;
    const char* name = l_checklstring(L, 1, &len);
    if (!name || len == 0) {
        Log("[twdll] LoadGame: invalid filename argument");
        l_pushboolean(L, 0);
        return 1;
    }
    std::wstring wname = tw_utf8_to_wide(name, len);
    twdll::TW_CAUniString unistr{
        static_cast<uint32_t>(wname.length()),
        static_cast<uint32_t>(wname.length()),
        wname.c_str()
    };
    auto* env = static_cast<twdll::TW_CampaignEnv*>(cm->m_campaign_env);
    if (g_load_game) {
        g_load_game(env, &unistr, 0);
    }
    Log("[twdll] LoadGame('%s'): scheduled load", name);
    l_pushboolean(L, 1);
    return 1;
}

/***
Requests the engine to cleanly exit the active campaign and return to the main menu.
@function ExitToMainMenu
@treturn boolean `true` if the exit request was dispatched
@usage
twdll.world.ExitToMainMenu()
*/
static int ExitToMainMenu(lua_State* L) {
    if (!g_campaign_model) {
        Log("[twdll] ExitToMainMenu: campaign model not available");
        l_pushboolean(L, 0);
        return 1;
    }
    auto* cm = static_cast<twdll::TW_CampaignModel*>(g_campaign_model);
    if (!cm->m_campaign_env) {
        Log("[twdll] ExitToMainMenu: campaign env not available");
        l_pushboolean(L, 0);
        return 1;
    }
    auto* env = static_cast<twdll::TW_CampaignEnv*>(cm->m_campaign_env);
    env->m_quit_to_main_menu = true;
    Log("[twdll] ExitToMainMenu: requested exit to main menu");
    l_pushboolean(L, 1);
    return 1;
}

/***
Requests the engine to cleanly exit the game process to Windows.
@function ExitGame
@treturn boolean `true` if the exit request was dispatched
@usage
twdll.world.ExitGame()
*/
static int ExitGame(lua_State* L) {
    if (!g_campaign_model) {
        Log("[twdll] ExitGame: campaign model not available");
        l_pushboolean(L, 0);
        return 1;
    }
    auto* cm = static_cast<twdll::TW_CampaignModel*>(g_campaign_model);
    if (!cm->m_campaign_env) {
        Log("[twdll] ExitGame: campaign env not available");
        l_pushboolean(L, 0);
        return 1;
    }
    auto* env = static_cast<twdll::TW_CampaignEnv*>(cm->m_campaign_env);
    env->m_quit_to_windows = true;
    Log("[twdll] ExitGame: requested exit to windows");
    l_pushboolean(L, 1);
    return 1;
}

// ---- Custom campaign keys ---------------------------------------------------
// The engine maps a campaign key to a content flag with hard-coded string compares:
// main_attila(_map) -> 1 (base game), bel_attila(_map) -> 0x20, cha_attila(_map) -> 0x80,
// anything else -> 0. Flag 0 means "DLC not owned": a mod campaign with its own key is
// shown as locked DLC (purchase dialog), is filtered out of multiplayer map lists and
// refused when joining a multiplayer campaign. Patching the final "xor eax,eax" (33 C0)
// into "jmp +0x10" (EB 10) makes unknown keys return 1, the base-game flag. Vanilla
// keys keep their flags, so vanilla and DLC campaigns behave exactly as before.
//
// Unlike other twdll patches this one is NOT rolled back on Lua teardown: the
// ownership checks run while the game moves between Lua states (frontend lobby ->
// campaign load), and rolling back in between would lock the campaign mid-load.
// It stays until AllowCustomCampaignKeys(false) or the process exits.
namespace {
constexpr size_t  kKeyPatchOffset = 4;
constexpr uint8_t kKeyOrig[2]  = {0x33, 0xC0}; // xor eax, eax  -> return 0 (locked)
constexpr uint8_t kKeyPatch[2] = {0xEB, 0x10}; // jmp +0x10     -> return 1 (base game)
} // namespace

// Returns 1 if unknown keys are treated as base game, 0 if not, -1 if the code was not found.
static int campaign_key_patch_state() {
    if (!g_campaign_key_content_tail_addr) return -1;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(g_campaign_key_content_tail_addr + kKeyPatchOffset);
    if (memcmp(p, kKeyPatch, 2) == 0) return 1;
    if (memcmp(p, kKeyOrig, 2) == 0) return 0;
    return -1;
}

static bool set_campaign_key_patch(bool enable) {
    const int state = campaign_key_patch_state();
    if (state < 0) {
        Log("[twdll] AllowCustomCampaignKeys: campaign key check not found (other game build?) - not patched");
        return false;
    }
    if (state == (enable ? 1 : 0)) return true;
    uint8_t* p = reinterpret_cast<uint8_t*>(g_campaign_key_content_tail_addr + kKeyPatchOffset);
    DWORD old_protect = 0;
    if (!VirtualProtect(p, 2, PAGE_EXECUTE_READWRITE, &old_protect)) {
        Log("[twdll] AllowCustomCampaignKeys: VirtualProtect failed (%lu)", GetLastError());
        return false;
    }
    memcpy(p, enable ? kKeyPatch : kKeyOrig, 2);
    VirtualProtect(p, 2, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), p, 2);
    Log("[twdll] AllowCustomCampaignKeys: %s at 0x%08X", enable ? "enabled" : "disabled",
        static_cast<unsigned int>(reinterpret_cast<uintptr_t>(p)));
    return true;
}

/***
Makes the game treat campaigns with custom keys as base-game content instead of
unowned DLC. Without it, a mod campaign whose key is not `main_attila`/`main_attila_map`
(or a DLC key) is shown as locked DLC, missing from multiplayer map lists and refused
when joining a multiplayer campaign. Vanilla and DLC campaigns are unaffected.

Call it from the frontend (main menu) script so it is in place before campaign
selection and the multiplayer lobby; every multiplayer player needs it. It stays in
effect until disabled or the game exits (it is not rolled back on Lua teardown).
@function AllowCustomCampaignKeys
@tparam[opt=true] boolean enabled true to allow custom keys, false to restore the vanilla check
@treturn boolean|nil true if custom keys are now allowed, false if not, nil if the check was not found in this game build
@usage
-- In the frontend script:
twdll.world.AllowCustomCampaignKeys()
*/
static int AllowCustomCampaignKeys(lua_State* L) {
    bool enable = true;
    if (l_type(L, 1) == LUA_TBOOLEAN) enable = l_tobool(L, 1);
    set_campaign_key_patch(enable);
    const int state = campaign_key_patch_state();
    if (state < 0) { l_pushnil(L); return 1; }
    l_pushboolean(L, state == 1);
    return 1;
}

/***
Returns whether campaigns with custom keys are currently treated as base-game content.
@function IsCustomCampaignKeysAllowed
@treturn boolean|nil true if allowed, false if the vanilla check is active, nil if the check was not found
@usage
if twdll.world.IsCustomCampaignKeysAllowed() then ... end
*/
static int IsCustomCampaignKeysAllowed(lua_State* L) {
    const int state = campaign_key_patch_state();
    if (state < 0) { l_pushnil(L); return 1; }
    l_pushboolean(L, state == 1);
    return 1;
}

// ---- Gift Region diplomacy ---------------------------------------------------
// Vanilla offers "Gift Region" only to hordes: the availability check (called with
// the two factions of a negotiation) requires, for each direction, a giver that is
// not a horde and a receiver that is a horde passing a second horde test. The
// giftable-region list builder then keeps only regions on the receiver's own list.
// Patching those conditional jumps opens the option to every faction.
//
//   group kCore (tested in game): direction 1 receiver checks + region list filter
//   group kReverse: the same receiver checks for the other direction
//   group kHordeGivers: lets a horde be the giver (both directions)
//
// Rolled back with the other world patches when the last Lua state closes; the
// campaign script re-applies it on every load.
namespace {
enum GiftGroup : int { kCore = 1, kReverse = 2, kHordeGivers = 4 };

struct GiftPatch {
    uintptr_t* base;
    size_t     offset;
    uint8_t    orig[2];
    uint8_t    patched[2];
    int        group;
    bool       written;   // true if twdll changed these bytes (restore only those)
};

GiftPatch g_gift_patches[] = {
    {&g_gift_region_availability_addr, 0x30, {0x74, 0x37}, {0x90, 0x90}, kCore,        false}, // receiver must be a horde
    {&g_gift_region_availability_addr, 0x3B, {0x74, 0x2C}, {0x90, 0x90}, kCore,        false}, // receiver second horde test
    {&g_gift_region_list_filter_addr,  0x24, {0x74, 0x44}, {0xEB, 0x44}, kCore,        false}, // only receiver-listed regions
    {&g_gift_region_availability_addr, 0x86, {0x74, 0x3D}, {0x90, 0x90}, kReverse,     false},
    {&g_gift_region_availability_addr, 0x91, {0x74, 0x32}, {0x90, 0x90}, kReverse,     false},
    {&g_gift_region_availability_addr, 0x25, {0x75, 0x42}, {0x90, 0x90}, kHordeGivers, false}, // giver must not be a horde
    {&g_gift_region_availability_addr, 0x7B, {0x75, 0x48}, {0x90, 0x90}, kHordeGivers, false},
};

// 1 = patched, 0 = original, -1 = not resolved or unexpected bytes
int gift_patch_state(const GiftPatch& gp) {
    if (!*gp.base) return -1;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(*gp.base + gp.offset);
    if (memcmp(p, gp.patched, 2) == 0) return 1;
    if (memcmp(p, gp.orig, 2) == 0) return 0;
    return -1;
}

bool gift_patch_write(GiftPatch& gp, bool patch) {
    uint8_t* p = reinterpret_cast<uint8_t*>(*gp.base + gp.offset);
    DWORD old_protect = 0;
    if (!VirtualProtect(p, 2, PAGE_EXECUTE_READWRITE, &old_protect)) return false;
    memcpy(p, patch ? gp.patched : gp.orig, 2);
    VirtualProtect(p, 2, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), p, 2);
    gp.written = patch;
    return true;
}

// Applies (wanted groups) and removes (other groups) atomically: nothing is written
// unless every site involved has the expected bytes.
bool set_gift_region_groups(int groups) {
    for (const GiftPatch& gp : g_gift_patches) {
        if (gift_patch_state(gp) < 0) {
            Log("[twdll] AllowGiftRegion: code not found or unexpected bytes (other game build?) - nothing patched");
            return false;
        }
    }
    for (GiftPatch& gp : g_gift_patches) {
        const bool want = (groups & gp.group) != 0;
        const int  state = gift_patch_state(gp);
        if (want && state == 0) {
            if (!gift_patch_write(gp, true)) return false;
        } else if (!want && state == 1 && gp.written) {
            // only undo what twdll wrote; a pre-patched process/file is left alone
            if (!gift_patch_write(gp, false)) return false;
        }
    }
    Log("[twdll] AllowGiftRegion: groups = 0x%X", groups);
    return true;
}

int active_gift_region_groups() {
    int active = kCore | kReverse | kHordeGivers;
    for (const GiftPatch& gp : g_gift_patches) {
        if (gift_patch_state(gp) != 1) active &= ~gp.group;
    }
    return active;
}

bool opt_bool(lua_State* L, int table_idx, const char* key) {
    if (l_type(L, table_idx) != LUA_TTABLE) return false;
    l_getfield(L, table_idx, key);
    const bool v = l_type(L, -1) == LUA_TBOOLEAN && l_tobool(L, -1);
    l_pop(L, 1);
    return v;
}
} // namespace

// Restores the Gift Region bytes twdll changed (called from uninstall_world_hook).
static void restore_gift_region() {
    bool any = false;
    for (GiftPatch& gp : g_gift_patches) {
        if (gp.written && gift_patch_state(gp) == 1) {
            gift_patch_write(gp, false);
            any = true;
        }
        gp.written = false;
    }
    if (any) Log("[twdll] AllowGiftRegion: restored vanilla diplomacy checks");
}

/***
Offers the vanilla "Gift Region" diplomacy option between any factions, not only to hordes.
By default it opens the option for the faction proposing the deal (the in-game tested
case). Options add the reverse direction (the other side may give regions) and let
hordes be givers; these two are not tested in game yet. A faction capital still cannot
be gifted. Every multiplayer player must apply the same settings. Rolled back when the
campaign's Lua state is torn down; call it again on every campaign load.
@function AllowGiftRegion
@tparam[opt=true] boolean enabled true to allow, false to restore the vanilla checks
@tparam[opt] table options `{ reverse = bool, horde_givers = bool }`
@treturn boolean|nil true if applied, false if it could not be applied, nil if the code was not found in this game build
@usage
-- In the campaign script:
twdll.world.AllowGiftRegion()
-- Also let the other side offer regions, and hordes give them:
twdll.world.AllowGiftRegion(true, { reverse = true, horde_givers = true })
-- Back to vanilla:
twdll.world.AllowGiftRegion(false)
*/
static int AllowGiftRegion(lua_State* L) {
    bool enable = true;
    if (l_type(L, 1) == LUA_TBOOLEAN) enable = l_tobool(L, 1);
    int groups = 0;
    if (enable) {
        groups = kCore;
        if (opt_bool(L, 2, "reverse")) groups |= kReverse;
        if (opt_bool(L, 2, "horde_givers")) groups |= kHordeGivers;
    }
    if (!g_gift_region_availability_addr || !g_gift_region_list_filter_addr) {
        Log("[twdll] AllowGiftRegion: signatures not resolved");
        l_pushnil(L);
        return 1;
    }
    l_pushboolean(L, set_gift_region_groups(groups));
    return 1;
}

/***
Returns which Gift Region unlocks are active.
@function GetGiftRegionState
@treturn table|nil `{ any = bool, reverse = bool, horde_givers = bool }`, or nil if the code was not found
@usage
local s = twdll.world.GetGiftRegionState()
if s and s.any then ... end
*/
static int GetGiftRegionState(lua_State* L) {
    if (!g_gift_region_availability_addr || !g_gift_region_list_filter_addr) { l_pushnil(L); return 1; }
    const int active = active_gift_region_groups();
    l_createtable(L, 0, 3);
    l_pushboolean(L, (active & kCore) != 0);         l_setfield(L, -2, "any");
    l_pushboolean(L, (active & kReverse) != 0);      l_setfield(L, -2, "reverse");
    l_pushboolean(L, (active & kHordeGivers) != 0);  l_setfield(L, -2, "horde_givers");
    return 1;
}

// ---- Custom battle default campaign map ---------------------------------------
// When the custom battle screen opens, the engine pre-selects the campaign map whose
// campaign_map_playable_areas mapname is the hard-coded string "main_attila_map".
// The selection code pushes that string's address; SetCustomBattleDefaultMap
// repoints the pushed address to a string owned by this (pinned) DLL. If no row has
// the requested mapname the game keeps its normal fallback.
// Not rolled back on Lua teardown (like AllowCustomCampaignKeys): the frontend Lua state
// closes soon after the main menu script runs, and the custom battle screen is built again
// when a custom battle ends, so a teardown restore made the screen's minimap
// (BattleMapLoader::OnCreate -> BattleGeneratorMap::Initialise) fall back to
// main_attila_map while its campaign selection came back as the chosen map. The string
// lives in this pinned DLL, so it stays valid until the game exits.
namespace {
constexpr size_t kDefaultMapImmOffset = 0x0B;    // imm32 of "push offset main_attila_map"
const char*      g_vanilla_default_map = nullptr; // the game's own string, read on first use
char             g_custom_default_map[64] = {};
bool             g_default_map_written = false;

uint32_t* default_map_imm() {
    return g_custom_battle_default_map_addr
        ? reinterpret_cast<uint32_t*>(g_custom_battle_default_map_addr + kDefaultMapImmOffset)
        : nullptr;
}

bool write_default_map_imm(const char* str) {
    uint32_t* imm = default_map_imm();
    DWORD old_protect = 0;
    if (!VirtualProtect(imm, 4, PAGE_EXECUTE_READWRITE, &old_protect)) return false;
    *imm = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(str));
    VirtualProtect(imm, 4, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), imm, 4);
    return true;
}

// Reads the string the selection code currently uses; null if unreadable.
const char* current_default_map() {
    uint32_t* imm = default_map_imm();
    if (!imm) return nullptr;
    const char* s = reinterpret_cast<const char*>(static_cast<uintptr_t>(*imm));
    if (s == g_custom_default_map) return s;
    MEMORY_BASIC_INFORMATION mbi = {};
    if (!VirtualQuery(s, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT) return nullptr;
    return s;
}
} // namespace

static void restore_custom_battle_default_map() {
    if (g_default_map_written && g_vanilla_default_map) {
        write_default_map_imm(g_vanilla_default_map);
        Log("[twdll] SetCustomBattleDefaultMap: restored '%s'", g_vanilla_default_map);
    }
    g_default_map_written = false;
}

/***
Sets which campaign map the custom battle screen selects when it opens. The game
pre-selects the `campaign_map_playable_areas` row whose `mapname` is `"main_attila_map"`;
this changes that name. Call it from the frontend (main menu) script. If no
custom-battle row has the given mapname, the game falls back to its normal behaviour.
A custom mapname (not main/bel/cha) also needs `AllowCustomCampaignKeys()`, otherwise
the map is shown as locked DLC. It stays in effect until it is changed or the game exits
(not rolled back on Lua teardown, because the screen is rebuilt after a custom battle
while no Lua state is loaded).
@function SetCustomBattleDefaultMap
@tparam[opt] string mapname `mapname` of a `campaign_map_playable_areas` row (max 63 characters), or nil to restore `"main_attila_map"`
@treturn string|nil the mapname now selected by default, or nil if the code was not found in this game build
@usage
twdll.world.SetCustomBattleDefaultMap("rom_third_age_map")
*/
static int SetCustomBattleDefaultMap(lua_State* L) {
    const char* cur = current_default_map();
    if (!cur) {
        Log("[twdll] SetCustomBattleDefaultMap: code not found (other game build?)");
        l_pushnil(L);
        return 1;
    }
    if (!g_vanilla_default_map) {
        if (cur == g_custom_default_map || strcmp(cur, "main_attila_map") != 0) {
            Log("[twdll] SetCustomBattleDefaultMap: unexpected default '%.63s' - not patched", cur);
            l_pushnil(L);
            return 1;
        }
        g_vanilla_default_map = cur;
    }

    size_t len = 0;
    const char* want = l_type(L, 1) == LUA_TSTRING ? l_checklstring(L, 1, &len) : nullptr;
    if (!want || len == 0 || strcmp(want, g_vanilla_default_map) == 0) {
        restore_custom_battle_default_map();
    } else if (len >= sizeof(g_custom_default_map)) {
        Log("[twdll] SetCustomBattleDefaultMap: mapname too long (%u)", static_cast<unsigned>(len));
    } else {
        // Point the code at the vanilla string while the buffer changes, then at the buffer.
        if (g_default_map_written) write_default_map_imm(g_vanilla_default_map);
        memcpy(g_custom_default_map, want, len + 1);
        if (write_default_map_imm(g_custom_default_map)) {
            g_default_map_written = true;
            Log("[twdll] SetCustomBattleDefaultMap: '%s'", g_custom_default_map);
        }
    }
    l_pushstring(L, current_default_map());
    return 1;
}

// ---- Governor protection on diplomacy region trades ----------------------------------
// A province governor lives in a settlement as the general of its garrison army. When the
// settlement changes owner, SETTLEMENT::handle_garrison_army_and_navy_pre_change_hands
// destroys that garrison army and calls CHARACTER::kill_instant(KILLED_IN_ACTION) on its
// general, so gifting or trading the region the governor lives in kills him.
// While enabled, every kill_instant call made from that change-hands step during an
// accepted diplomacy region trade runs with the character's immortal flag set, so the
// engine records DEATH_TYPE_CONVALESCING instead; the flag is put back to its previous
// value right after. Captures, sacks, occupation decisions and script transfers are not
// affected. Both detours are removed on Lua teardown.
namespace {
using FnRegionTradeApply = void(__fastcall*)(void* self, void* edx);
using FnKillInstant      = void(__fastcall*)(twdll::TW_Character* self, void* edx, int death_type);
// Length of handle_garrison_army_and_navy_pre_change_hands; both of its kill_instant
// calls return inside it.
constexpr uintptr_t kPreChangeHandsSize = 0x91;

FnRegionTradeApply g_orig_region_trade_apply = nullptr;
FnKillInstant      g_orig_kill_instant = nullptr;
bool               g_governor_hooks_installed = false;
int                g_region_trade_depth = 0;

void __fastcall hooked_region_trade_apply(void* self, void* edx) {
    ++g_region_trade_depth;
    g_orig_region_trade_apply(self, edx);
    --g_region_trade_depth;
}

void __fastcall hooked_kill_instant(twdll::TW_Character* self, void* edx, int death_type) {
    const uintptr_t ret = reinterpret_cast<uintptr_t>(_ReturnAddress());
    if (g_region_trade_depth > 0 && self != nullptr &&
        ret - g_settlement_pre_change_hands_addr < kPreChangeHandsSize) {
        const bool was_immortal = self->details.m_is_immortal;
        self->details.m_is_immortal = true;
        g_orig_kill_instant(self, edx, death_type);
        self->details.m_is_immortal = was_immortal;
        Log("[twdll] ProtectGovernorsOnRegionTrade: kept garrison general 0x%08X alive (immortal flag restored to %d)",
            reinterpret_cast<uintptr_t>(self), was_immortal ? 1 : 0);
        return;
    }
    g_orig_kill_instant(self, edx, death_type);
}

void remove_governor_hooks() {
    if (!g_governor_hooks_installed) return;
    void* trade = reinterpret_cast<void*>(g_region_trade_apply_addr);
    void* kill  = reinterpret_cast<void*>(g_character_kill_instant_addr);
    MH_DisableHook(trade);
    MH_DisableHook(kill);
    MH_RemoveHook(trade);
    MH_RemoveHook(kill);
    g_orig_region_trade_apply = nullptr;
    g_orig_kill_instant = nullptr;
    g_region_trade_depth = 0;
    g_governor_hooks_installed = false;
    Log("[twdll] ProtectGovernorsOnRegionTrade: hooks removed");
}

bool install_governor_hooks() {
    if (g_governor_hooks_installed) return true;
    void* trade = reinterpret_cast<void*>(g_region_trade_apply_addr);
    void* kill  = reinterpret_cast<void*>(g_character_kill_instant_addr);
    const bool trade_created = MH_CreateHook(trade, reinterpret_cast<void*>(&hooked_region_trade_apply),
                                             reinterpret_cast<void**>(&g_orig_region_trade_apply)) == MH_OK;
    const bool kill_created  = MH_CreateHook(kill, reinterpret_cast<void*>(&hooked_kill_instant),
                                             reinterpret_cast<void**>(&g_orig_kill_instant)) == MH_OK;
    if (trade_created && kill_created &&
        MH_EnableHook(trade) == MH_OK && MH_EnableHook(kill) == MH_OK) {
        g_governor_hooks_installed = true;
        Log("[twdll] ProtectGovernorsOnRegionTrade: enabled");
        return true;
    }
    if (trade_created) { MH_DisableHook(trade); MH_RemoveHook(trade); }
    if (kill_created)  { MH_DisableHook(kill);  MH_RemoveHook(kill); }
    g_orig_region_trade_apply = nullptr;
    g_orig_kill_instant = nullptr;
    Log("[twdll] ProtectGovernorsOnRegionTrade: hook install failed - vanilla behaviour kept");
    return false;
}
} // namespace

/***
Keeps province governors alive when the region they live in changes hands through an
accepted diplomacy deal: the vanilla Gift Region option, and regions offered or demanded
in any other deal. The engine normally kills the general of the settlement's garrison
(the governor living there) on every change of owner. While this is on, it records him
as convalescing (wounded) instead, like an immortal character, and his own immortality
setting is left exactly as it was (a mortal governor stays mortal). Captures, sacks,
occupation decisions and `cm:transfer_region_to_faction` are not affected. Deals run on
every machine, so in multiplayer every player must have it on. Removed when the
campaign's Lua state is torn down; call it again on every campaign load.
@function ProtectGovernorsOnRegionTrade
@tparam[opt=true] boolean enabled true to protect governors, false for vanilla behaviour
@treturn boolean|nil true if protection is now on, false if it is off, nil if the code was not found in this game build
@usage
-- In the campaign script:
twdll.world.ProtectGovernorsOnRegionTrade()
-- Back to vanilla:
twdll.world.ProtectGovernorsOnRegionTrade(false)
*/
static int ProtectGovernorsOnRegionTrade(lua_State* L) {
    bool enable = true;
    if (l_type(L, 1) == LUA_TBOOLEAN) enable = l_tobool(L, 1);
    if (!g_region_trade_apply_addr || !g_settlement_pre_change_hands_addr || !g_character_kill_instant_addr) {
        Log("[twdll] ProtectGovernorsOnRegionTrade: signatures not resolved");
        l_pushnil(L);
        return 1;
    }
    if (enable) install_governor_hooks();
    else remove_governor_hooks();
    l_pushboolean(L, g_governor_hooks_installed);
    return 1;
}

// ---- AI recruitment region inside the chosen province -------------------------------
// The campaign AI picks a province to recruit an army in, then the region the army must
// stand in: the first region in the province's own list (usually the capital). Its route
// planner accepts any settlement of that province as the place to recruit, so an army that
// already stands in another region of the province is told to stay, while the step that
// issues the recruit order waits for it to be in that first region: it never recruits.
// While enabled, an army standing in a region of the chosen province that its own faction
// owns recruits there. Units and recruitment capacity are province-wide, so it gets the
// same units without walking to the capital. Restored on Lua teardown.
namespace {
constexpr uintptr_t kRegionCallOffset = 0x10;   // E8 rel32 "call region-of" in the signature
uintptr_t g_region_of_fn = 0;                   // original call target (thiscall, ecx = entry)
int32_t   g_region_call_original_rel = 0;
bool      g_army_region_recruit_on = false;

twdll::TW_CaiRegion* __cdecl resolve_recruit_region(twdll::TW_CaiResourceMobile* army,
                                                    twdll::TW_CaiFactionProvince* province,
                                                    twdll::TW_CaiRegion* chosen) {
    if (!army || !province || !chosen) return chosen;
    twdll::TW_CaiRegion* here = army->m_region;
    if (!here || here == chosen) return chosen;
    if (!here->m_owner_link || here->m_owner_link->m_owner != army->m_owner) return chosen;
    for (int i = 0; i < province->m_regions.size(); ++i) {
        if (province->m_regions[i] == here) return here;
    }
    return chosen;
}

// Replaces the call at the patch site. esi = the province candidate being scored ([esi] is the
// CAI faction-province); the caller's army pointer is at [caller esp + 0x88].
__declspec(naked) void HookedRecruitRegionOf() {
    __asm {
        call dword ptr [g_region_of_fn]  // eax = region the engine chose
        push ecx
        push edx
        push eax                         // chosen
        push dword ptr [esi]             // CAI faction-province
        push dword ptr [esp + 0x9C]      // army: caller esp + 0x88 (+ return address + 4 pushes)
        call resolve_recruit_region
        add esp, 12
        pop edx
        pop ecx
        ret
    }
}

bool set_region_call(int32_t rel) {
    int32_t* p = reinterpret_cast<int32_t*>(g_ai_recruit_region_pick_addr + kRegionCallOffset + 1);
    DWORD old_protect = 0;
    if (!VirtualProtect(p, 4, PAGE_EXECUTE_READWRITE, &old_protect)) {
        Log("[twdll] EnableAiRecruitInArmyRegion: VirtualProtect failed (%lu)", GetLastError());
        return false;
    }
    *p = rel;
    VirtualProtect(p, 4, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), p, 4);
    return true;
}

bool install_army_region_recruit() {
    if (g_army_region_recruit_on) return true;
    uint8_t* call = reinterpret_cast<uint8_t*>(g_ai_recruit_region_pick_addr + kRegionCallOffset);
    if (call[0] != 0xE8) {
        Log("[twdll] EnableAiRecruitInArmyRegion: call not found at the patch site - not patched");
        return false;
    }
    g_region_call_original_rel = *reinterpret_cast<int32_t*>(call + 1);
    g_region_of_fn = reinterpret_cast<uintptr_t>(call + 5) + g_region_call_original_rel;
    const int32_t rel = static_cast<int32_t>(reinterpret_cast<intptr_t>(&HookedRecruitRegionOf) -
                                             reinterpret_cast<intptr_t>(call + 5));
    if (!set_region_call(rel)) return false;
    g_army_region_recruit_on = true;
    return true;
}

void remove_army_region_recruit() {
    if (!g_army_region_recruit_on) return;
    set_region_call(g_region_call_original_rel);
    g_army_region_recruit_on = false;
    Log("[twdll] EnableAiRecruitInArmyRegion: engine recruitment region restored");
}
} // namespace

/***
Fixes AI armies that never recruit while standing in a non-capital region of the province the
AI chose to recruit them in. The AI sends such an army to "recruit in the province" and lets it
stay where it is, but only issues the recruit order once the army stands in the province's first
region (usually the capital), so the army waits forever. While this is on, an AI army standing in
a region of the chosen province that its faction owns recruits there. Units and recruitment
capacity come from the whole province, so it recruits the same units. Armies outside the chosen
province and human factions are unchanged. AI turns run on every machine, so in multiplayer every
player must have it on. Removed when the campaign's Lua state is torn down; call it again on every
campaign load.
@function EnableAiRecruitInArmyRegion
@tparam[opt=true] boolean enabled true for the fix, false for vanilla behaviour
@treturn boolean|nil true if the fix is now on, false if it is off, nil if the code was not found in this game build
@usage
-- In the campaign script:
twdll.world.EnableAiRecruitInArmyRegion()
*/
static int EnableAiRecruitInArmyRegion(lua_State* L) {
    bool enable = true;
    if (l_type(L, 1) == LUA_TBOOLEAN) enable = l_tobool(L, 1);
    if (!g_ai_recruit_region_pick_addr) {
        Log("[twdll] EnableAiRecruitInArmyRegion: signature not resolved");
        l_pushnil(L);
        return 1;
    }
    if (enable) {
        const bool ok = install_army_region_recruit();
        Log("[twdll] EnableAiRecruitInArmyRegion: %s", ok ? "enabled" : "patch failed - vanilla behaviour kept");
    } else {
        remove_army_region_recruit();
    }
    l_pushboolean(L, g_army_region_recruit_on);
    return 1;
}

// ---- Settlement battle tile follows the main building's culture ---------------------
// The game picks a settlement's battle tile groups (level<N>_<subculture>, level<N>_<culture>,
// <subculture>, <culture>) from the subculture of the settlement's OWNER, while the battle's
// walls and siege equipment come from the main building, which keeps its culture when the
// settlement changes hands. A culture whose tiles are walled differently from the building's
// then fights on the wrong walls. While enabled, the tile builder gets the building's own
// subculture when the main building is not one of the owner's culture variants
// (building_culture_variants): a native building keeps the owner's tiles. Restored on Lua
// teardown.
namespace {
constexpr uintptr_t kTileSubcultureCallOffset = 0x09;   // E8 rel32 "call faction-subculture"
constexpr uintptr_t kOwnerPrimarySlotCallOffset = 0x0F; // E8 rel32 "call primary slot" in the owner lookup
constexpr int       kMaxCultureSubs = 64;
constexpr int       kMaxTileLogs = 32;
using FnPrimarySlot = void*(__thiscall*)(void* slots);

uintptr_t     g_tile_faction_subculture_fn = 0;  // original call target (thiscall, ecx = FACTION)
int32_t       g_tile_subculture_original_rel = 0;
FnPrimarySlot g_primary_slot_fn = nullptr;
bool          g_building_culture_tiles_on = false;
int           g_tile_logs = 0;

// culture record -> its first subculture in the subcultures table, for variant rows that name a
// culture only. Filled when enabled; DB records live as long as the game.
struct CultureSubculture {
    const void*                        culture;
    const twdll::TW_SubcultureRecord*  subculture;
};
CultureSubculture g_culture_subs[kMaxCultureSubs];
int               g_culture_sub_count = 0;

void fill_culture_subcultures() {
    g_culture_sub_count = 0;
    auto* dbs = twdll::TW_Databases::get();
    if (!dbs || !dbs->subcultures || !dbs->subcultures->m_elements) {
        Log("[twdll] EnableSettlementTileByBuildingCulture: subcultures table not found - culture-only buildings keep the owner's tiles");
        return;
    }
    const auto* table = dbs->subcultures;
    for (uint32_t i = 0; i < table->m_size && g_culture_sub_count < kMaxCultureSubs; ++i) {
        const auto* sub = static_cast<const twdll::TW_SubcultureRecord*>(table->m_elements[i]);
        if (!sub || !sub->m_culture) continue;
        bool known = false;
        for (int k = 0; k < g_culture_sub_count; ++k) {
            if (g_culture_subs[k].culture == sub->m_culture) { known = true; break; }
        }
        if (!known) g_culture_subs[g_culture_sub_count++] = {sub->m_culture, sub};
    }
}

const twdll::TW_SubcultureRecord* first_subculture_of(const void* culture) {
    for (int k = 0; k < g_culture_sub_count; ++k) {
        if (g_culture_subs[k].culture == culture) return g_culture_subs[k].subculture;
    }
    return nullptr;
}

// The main building's level record, the way the engine's settlement lookups reach it.
const twdll::TW_BuildingLevelRecord* main_building_level(const twdll::TW_Settlement* settlement) {
    const auto* region = static_cast<const twdll::TW_Region*>(settlement->m_region);
    if (!region || !region->m_slots) return nullptr;
    const auto* slot = static_cast<const twdll::TW_RegionSlot*>(g_primary_slot_fn(region->m_slots));
    if (!slot || !slot->m_building_link || !slot->m_building_link->m_building) return nullptr;
    return slot->m_building_link->m_building->m_level_record;
}

const char* record_key(const twdll::TW_CAString& key) {
    return key.m_data ? key.m_data : "?";
}

const twdll::TW_SubcultureRecord* __cdecl pick_tile_subculture(const twdll::TW_Settlement* settlement,
                                                               const twdll::TW_Faction* owner,
                                                               const twdll::TW_SubcultureRecord* owner_sub) {
    if (!settlement || !owner || !owner_sub) return owner_sub;
    __try {
        const twdll::TW_BuildingLevelRecord* level = main_building_level(settlement);
        if (!level) return owner_sub;
        const auto& rows = level->m_permitted_culture_variants;
        const twdll::TW_SubcultureRecord* building_sub = nullptr;
        for (int i = 0; i < rows.size(); ++i) {
            const twdll::TW_BuildingCultureVariantRecord* v = rows[i].m_variant;
            if (!v) continue;
            // the most specific field of a row says whom it is for
            const bool owners = v->m_faction    ? v->m_faction == owner->m_faction_record
                              : v->m_subculture ? v->m_subculture == owner_sub
                              : !v->m_culture || v->m_culture == owner_sub->m_culture;
            if (owners) return owner_sub;
            if (!building_sub) {
                building_sub = v->m_subculture ? v->m_subculture
                             : v->m_faction    ? v->m_faction->m_subculture
                             : first_subculture_of(v->m_culture);
            }
        }
        if (!building_sub || building_sub == owner_sub) return owner_sub;
        if (g_tile_logs < kMaxTileLogs) {
            ++g_tile_logs;
            Log("[twdll] settlement tile: %s owned by %s -> %s tiles",
                record_key(level->m_key),
                owner->m_faction_record ? record_key(owner->m_faction_record->m_key) : "?",
                record_key(building_sub->m_key));
        }
        return building_sub;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return owner_sub;
    }
}

// Replaces the call at the patch site (ecx = owner FACTION). The tile builder keeps the
// settlement in ebp.
__declspec(naked) void HookedTileSubculture() {
    __asm {
        push ecx                                       // owner faction
        call dword ptr [g_tile_faction_subculture_fn]  // eax = owner subculture
        pop ecx
        push eax                                       // owner subculture
        push ecx                                       // owner faction
        push ebp                                       // settlement
        call pick_tile_subculture
        add esp, 12
        ret
    }
}

bool set_tile_subculture_call(int32_t rel) {
    int32_t* p = reinterpret_cast<int32_t*>(g_settlement_tile_subculture_addr + kTileSubcultureCallOffset + 1);
    DWORD old_protect = 0;
    if (!VirtualProtect(p, 4, PAGE_EXECUTE_READWRITE, &old_protect)) {
        Log("[twdll] EnableSettlementTileByBuildingCulture: VirtualProtect failed (%lu)", GetLastError());
        return false;
    }
    *p = rel;
    VirtualProtect(p, 4, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), p, 4);
    return true;
}

bool install_building_culture_tiles() {
    if (g_building_culture_tiles_on) return true;
    uint8_t* call = reinterpret_cast<uint8_t*>(g_settlement_tile_subculture_addr + kTileSubcultureCallOffset);
    uint8_t* slot_call = reinterpret_cast<uint8_t*>(g_settlement_owner_addr + kOwnerPrimarySlotCallOffset);
    if (call[0] != 0xE8 || slot_call[0] != 0xE8) {
        Log("[twdll] EnableSettlementTileByBuildingCulture: calls not found at the patch sites - not patched");
        return false;
    }
    g_primary_slot_fn = reinterpret_cast<FnPrimarySlot>(
        reinterpret_cast<uintptr_t>(slot_call + 5) + *reinterpret_cast<int32_t*>(slot_call + 1));
    fill_culture_subcultures();
    g_tile_subculture_original_rel = *reinterpret_cast<int32_t*>(call + 1);
    g_tile_faction_subculture_fn = reinterpret_cast<uintptr_t>(call + 5) + g_tile_subculture_original_rel;
    const int32_t rel = static_cast<int32_t>(reinterpret_cast<intptr_t>(&HookedTileSubculture) -
                                             reinterpret_cast<intptr_t>(call + 5));
    if (!set_tile_subculture_call(rel)) return false;
    g_tile_logs = 0;
    g_building_culture_tiles_on = true;
    return true;
}

void remove_building_culture_tiles() {
    if (!g_building_culture_tiles_on) return;
    set_tile_subculture_call(g_tile_subculture_original_rel);
    g_building_culture_tiles_on = false;
    Log("[twdll] EnableSettlementTileByBuildingCulture: owner-culture settlement tiles restored");
}
} // namespace

/***
Makes a settlement's battle map follow the culture of its main building instead of its owner's.
The game picks the settlement tiles (and so the walls you see) from the owner's subculture and
culture, while the battle's wall height and siege equipment come from the main building, which
keeps its culture when the settlement is captured. When two cultures wall their settlements
differently (one has 15 m walls at a level where the other has 8 m), a captured settlement then
fights on walls that do not match its building. While this is on, a settlement whose main building
is not one of the owner's culture variants (building_culture_variants: the faction, subculture or
culture of a row) uses the building's subculture for its tiles; buildings that list the owner keep
the owner's tiles, as in the game. A row that names only a culture uses that culture's first
subculture in the subcultures table. Settlement battles are built from campaign data, so in
multiplayer every player must have it on. Removed when the campaign's Lua state is torn down; call
it again on every campaign load.
@function EnableSettlementTileByBuildingCulture
@tparam[opt=true] boolean enabled true for building-culture tiles, false for vanilla behaviour
@treturn boolean|nil true if it is now on, false if it is off, nil if the code was not found in this game build
@usage
-- In the campaign script:
twdll.world.EnableSettlementTileByBuildingCulture()
*/
static int EnableSettlementTileByBuildingCulture(lua_State* L) {
    bool enable = true;
    if (l_type(L, 1) == LUA_TBOOLEAN) enable = l_tobool(L, 1);
    if (!g_settlement_tile_subculture_addr || !g_settlement_owner_addr) {
        Log("[twdll] EnableSettlementTileByBuildingCulture: signatures not resolved");
        l_pushnil(L);
        return 1;
    }
    if (enable) {
        const bool ok = install_building_culture_tiles();
        Log("[twdll] EnableSettlementTileByBuildingCulture: %s (%d cultures mapped)",
            ok ? "enabled" : "patch failed - vanilla behaviour kept", g_culture_sub_count);
    } else {
        remove_building_culture_tiles();
    }
    l_pushboolean(L, g_building_culture_tiles_on);
    return 1;
}

// ---- Disbanding the units of immortal characters ------------------------------------
// UNIT::can_disband refuses a unit whose commander is immortal, so the campaign units panel
// greys out Disband and the disband step skips the unit. The disband itself is safe for such
// a character: it calls CHARACTER::kill_instant, which records an immortal character as
// convalescing (wounded) instead of dead, as when he falls in battle.
// While enabled, a human faction's unit whose only refusal is its immortal commander can be
// disbanded: when UNIT::can_disband is asked by the units panel or from inside the
// CCQ_DISBAND_UNIT command, the commander's immortal flag is cleared while the vanilla check
// runs again and put back right after. AI factions and every other disband path are unchanged.
// Both detours are removed on Lua teardown.
namespace {
using FnUnitCanDisband = bool(__fastcall*)(twdll::TW_Unit* self, void* edx);
using FnCcqDisbandUnit = void(__cdecl*)(void* a, void* b, void* c, void* d);
// Length of the units panel "can the selection be disbanded" function; its UNIT::can_disband
// call returns inside it.
constexpr uintptr_t kUnitsPanelCanDisbandSize = 0x278;

FnUnitCanDisband g_orig_unit_can_disband = nullptr;
FnCcqDisbandUnit g_orig_ccq_disband_unit = nullptr;
bool             g_disband_immortal_hooks_installed = false;
int              g_ccq_disband_depth = 0;

void __cdecl hooked_ccq_disband_unit(void* a, void* b, void* c, void* d) {
    ++g_ccq_disband_depth;
    g_orig_ccq_disband_unit(a, b, c, d);
    --g_ccq_disband_depth;
}

bool __fastcall hooked_unit_can_disband(twdll::TW_Unit* self, void* edx) {
    if (g_orig_unit_can_disband(self, edx)) return true;
    const uintptr_t ret = reinterpret_cast<uintptr_t>(_ReturnAddress());
    const bool from_panel = ret - g_units_panel_can_disband_addr < kUnitsPanelCanDisbandSize;
    if (!from_panel && g_ccq_disband_depth == 0) return false;
    twdll::TW_Character* commander = self ? self->m_commander.get() : nullptr;
    if (!commander || !commander->details.m_is_immortal) return false;
    twdll::TW_MilitaryForce* force = self->get_military_force();
    twdll::TW_Faction* faction = force ? force->m_faction_link.get() : nullptr;
    if (!faction || !faction->is_human) return false;
    commander->details.m_is_immortal = false;
    const bool ok = g_orig_unit_can_disband(self, edx);
    commander->details.m_is_immortal = true;
    if (ok && !from_panel) {
        Log("[twdll] AllowDisbandImmortalCharacters: disbanding unit 0x%08X of immortal character 0x%08X",
            reinterpret_cast<uintptr_t>(self), reinterpret_cast<uintptr_t>(commander));
    }
    return ok;
}

void remove_disband_immortal_hooks() {
    if (!g_disband_immortal_hooks_installed) return;
    void* can_disband = reinterpret_cast<void*>(g_unit_can_disband_addr);
    void* command     = reinterpret_cast<void*>(g_ccq_disband_unit_addr);
    MH_DisableHook(can_disband);
    MH_DisableHook(command);
    MH_RemoveHook(can_disband);
    MH_RemoveHook(command);
    g_orig_unit_can_disband = nullptr;
    g_orig_ccq_disband_unit = nullptr;
    g_ccq_disband_depth = 0;
    g_disband_immortal_hooks_installed = false;
    Log("[twdll] AllowDisbandImmortalCharacters: hooks removed");
}

bool install_disband_immortal_hooks() {
    if (g_disband_immortal_hooks_installed) return true;
    void* can_disband = reinterpret_cast<void*>(g_unit_can_disband_addr);
    void* command     = reinterpret_cast<void*>(g_ccq_disband_unit_addr);
    const bool check_created   = MH_CreateHook(can_disband, reinterpret_cast<void*>(&hooked_unit_can_disband),
                                               reinterpret_cast<void**>(&g_orig_unit_can_disband)) == MH_OK;
    const bool command_created = MH_CreateHook(command, reinterpret_cast<void*>(&hooked_ccq_disband_unit),
                                               reinterpret_cast<void**>(&g_orig_ccq_disband_unit)) == MH_OK;
    if (check_created && command_created &&
        MH_EnableHook(can_disband) == MH_OK && MH_EnableHook(command) == MH_OK) {
        g_disband_immortal_hooks_installed = true;
        Log("[twdll] AllowDisbandImmortalCharacters: enabled");
        return true;
    }
    if (check_created)   { MH_DisableHook(can_disband); MH_RemoveHook(can_disband); }
    if (command_created) { MH_DisableHook(command);     MH_RemoveHook(command); }
    g_orig_unit_can_disband = nullptr;
    g_orig_ccq_disband_unit = nullptr;
    Log("[twdll] AllowDisbandImmortalCharacters: hook install failed - vanilla behaviour kept");
    return false;
}
} // namespace

/***
Lets the player disband the units of immortal characters (their bodyguard units). The game
greys out Disband for such a unit and skips it in a disband order. While this is on, a human
faction's unit whose only obstacle is its immortal commander can be disbanded, from the units
panel and through the disband order; the character is then recorded as convalescing (wounded),
exactly as when he falls in battle, and comes back as wounded immortals do. The game's other
rules are kept (for example, a general's unit can only be disbanded together with his whole
army). AI factions and automatic disbands are unchanged. The disband order runs on every
machine, so in multiplayer every player must have it on. Removed when the campaign's Lua
state is torn down; call it again on every campaign load.
@function AllowDisbandImmortalCharacters
@tparam[opt=true] boolean enabled true to allow it, false for vanilla behaviour
@treturn boolean|nil true if it is now allowed, false if not, nil if the code was not found in this game build
@usage
-- In the campaign script:
twdll.world.AllowDisbandImmortalCharacters()
-- Back to vanilla:
twdll.world.AllowDisbandImmortalCharacters(false)
*/
static int AllowDisbandImmortalCharacters(lua_State* L) {
    bool enable = true;
    if (l_type(L, 1) == LUA_TBOOLEAN) enable = l_tobool(L, 1);
    if (!g_unit_can_disband_addr || !g_ccq_disband_unit_addr || !g_units_panel_can_disband_addr) {
        Log("[twdll] AllowDisbandImmortalCharacters: signatures not resolved");
        l_pushnil(L);
        return 1;
    }
    if (enable) install_disband_immortal_hooks();
    else remove_disband_immortal_hooks();
    l_pushboolean(L, g_disband_immortal_hooks_installed);
    return 1;
}

// ---- Third level pip on skill cards ---------------------------------------------------
// The skill tree card updater sets the level pips with two hard-coded calls of the pip setter
// (levels 1 and 2). The setter finds the card component "level<n>" and turns it on when the
// skill level is >= n, and does nothing when the component does not exist. While enabled, the
// second call also sets pip 3, so a layout with a "level3" component shows a third level.
namespace {
constexpr uintptr_t kPipCallOffset = 0x0D;       // E8 rel32 of the "push 2" call in the signature
uintptr_t g_skill_pip_fn = 0;                    // pip setter (thiscall, 1 stack arg, ret 4)
int32_t   g_skill_pip_original_rel = 0;
bool      g_skill_pip3_on = false;

// Replaces the call at the patch site: setter(n), then setter(3) with the same this.
__declspec(naked) void HookedSkillPip() {
    __asm {
        push ecx
        push dword ptr [esp + 8]         // n (ecx pushed above, return address, then n)
        call dword ptr [g_skill_pip_fn]  // callee removes its argument
        pop ecx
        mov dword ptr [esp + 4], 3
        jmp dword ptr [g_skill_pip_fn]   // tail call: returns to the original caller
    }
}

bool set_skill_pip_call(int32_t rel) {
    int32_t* p = reinterpret_cast<int32_t*>(g_skill_pip_site_addr + kPipCallOffset + 1);
    DWORD old_protect = 0;
    if (!VirtualProtect(p, 4, PAGE_EXECUTE_READWRITE, &old_protect)) {
        Log("[twdll] EnableThirdSkillLevelPip: VirtualProtect failed (%lu)", GetLastError());
        return false;
    }
    *p = rel;
    VirtualProtect(p, 4, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), p, 4);
    return true;
}

bool install_skill_pip3() {
    if (g_skill_pip3_on) return true;
    uint8_t* call = reinterpret_cast<uint8_t*>(g_skill_pip_site_addr + kPipCallOffset);
    uint8_t* first = reinterpret_cast<uint8_t*>(g_skill_pip_site_addr + 4);
    if (call[0] != 0xE8 || first[0] != 0xE8) {
        Log("[twdll] EnableThirdSkillLevelPip: call not found at the patch site - not patched");
        return false;
    }
    g_skill_pip_original_rel = *reinterpret_cast<int32_t*>(call + 1);
    g_skill_pip_fn = reinterpret_cast<uintptr_t>(call + 5) + g_skill_pip_original_rel;
    // both calls must go to the same setter
    if (reinterpret_cast<uintptr_t>(first + 5) + *reinterpret_cast<int32_t*>(first + 1) != g_skill_pip_fn) {
        Log("[twdll] EnableThirdSkillLevelPip: the two pip calls differ - not patched");
        return false;
    }
    const int32_t rel = static_cast<int32_t>(reinterpret_cast<intptr_t>(&HookedSkillPip) -
                                             reinterpret_cast<intptr_t>(call + 5));
    if (!set_skill_pip_call(rel)) return false;
    g_skill_pip3_on = true;
    return true;
}

void remove_skill_pip3() {
    if (!g_skill_pip3_on) return;
    set_skill_pip_call(g_skill_pip_original_rel);
    g_skill_pip3_on = false;
    Log("[twdll] EnableThirdSkillLevelPip: engine pip calls restored");
}
} // namespace

/***
Makes character skill cards show a third level pip. The skill tree card sets its level pips with
two hard-coded calls (levels 1 and 2); the campaign UI layout needs a component named "level3"
on the card (a copy of "level2" placed one step further) for the pip to appear, and levels 3 and
above in the skill's DB rows (character_skill_level_details and ..._to_effects_junctions). The
pip is display only; it does not change which levels the game allows. Without a "level3"
component the call does nothing. Removed when the campaign's Lua state is torn down; call it
again on every campaign load.
@function EnableThirdSkillLevelPip
@tparam[opt=true] boolean enabled true to set pip 3 as well, false for vanilla behaviour
@treturn boolean|nil true if the third pip is now on, false if it is off, nil if the code was not found in this game build
@usage
twdll.world.EnableThirdSkillLevelPip()
*/
static int EnableThirdSkillLevelPip(lua_State* L) {
    bool enable = true;
    if (l_type(L, 1) == LUA_TBOOLEAN) enable = l_tobool(L, 1);
    if (!g_skill_pip_site_addr) {
        Log("[twdll] EnableThirdSkillLevelPip: signature not resolved");
        l_pushnil(L);
        return 1;
    }
    if (enable) {
        const bool ok = install_skill_pip3();
        Log("[twdll] EnableThirdSkillLevelPip: %s", ok ? "enabled" : "patch failed - vanilla behaviour kept");
    } else {
        remove_skill_pip3();
    }
    l_pushboolean(L, g_skill_pip3_on);
    return 1;
}

// ---- Campaign script events through the command queue ----------------------------------
// Warhammer 3's CampaignUI.TriggerCampaignScriptEvent for Attila. The game's campaign commands
// (CCQ_*) are what makes multiplayer stay in sync: the machine that issues one writes it into
// its local command queue, each tick carries every player's queue, and every machine runs the
// command's handler in the same tick. The commands live in a registry keyed by a hash of their
// name; twdll adds one more, CCQ_TWDLL_SCRIPT_EVENT (payload: faction cqi, trigger string), whose
// handler calls the Lua function given to SetScriptEventHandler. A machine whose registry lacks
// the command skips it (process_commands ignores unknown ids).
// The registry cannot remove an entry: SetScriptEventHandler(nil) and Lua teardown set the
// entry's handler to nullptr, which process_commands treats as "skip", as for an unknown id.
namespace {
constexpr const char* kScriptEventCommandName = "CCQ_TWDLL_SCRIPT_EVENT";
constexpr uint8_t     kScriptEventVersion     = 1;     // payload format: u32 cqi, u16 length, bytes
constexpr uint32_t    kScriptEventHeaderSize  = 7;     // u16 size, u32 id, u8 version
constexpr uint32_t    kScriptEventMaxTrigger  = 1024;  // bytes; one tick's queue holds 20 KB
const std::string     kScriptEventHandlerKey  = std::string(TWDLL_NAMESPACE) + ".script_event_handler";

uint32_t   g_script_event_id      = 0;        // command id, set once registered
bool       g_script_event_on      = false;    // the registry entry points at our handler
lua_State* g_script_event_lua     = nullptr;  // Lua state that holds the handler
void*      g_script_event_lua_G   = nullptr;  // its global_State, to recognise it on teardown

void* lua_global_of(lua_State* L) {
    return L ? reinterpret_cast<twdll::TW_LuaStateHeader*>(L)->l_G : nullptr;
}

void __cdecl script_event_dispatch(twdll::TW_CampaignCommandReader* reader, void* /*campaign_model*/) {
    if (!reader || reader->m_error || !reader->m_cq) return;
    if (reader->m_version != kScriptEventVersion) {
        Log("[twdll] script event: version %u not understood - skipped", reader->m_version);
        return;
    }
    const uint8_t* p   = reader->m_cq->m_data + reader->m_cursor;
    const uint32_t end = reader->m_start + reader->m_size;
    if (end > sizeof(reader->m_cq->m_data) || reader->m_cursor + 6 > end) return;
    const uint32_t cqi = p[0] | (p[1] << 8) | (p[2] << 16) | (static_cast<uint32_t>(p[3]) << 24);
    const uint32_t len = p[4] | (p[5] << 8);
    if (reader->m_cursor + 6 + len > end) return;
    const std::string trigger(reinterpret_cast<const char*>(p + 6), len);

    lua_State* L = g_script_event_lua;
    if (!L) {
        Log("[twdll] script event '%s' (faction cqi %u): no handler - skipped", trigger.c_str(), cqi);
        return;
    }
    l_getfield(L, LUA_REGISTRYINDEX, kScriptEventHandlerKey.c_str());
    if (l_type(L, -1) != LUA_TFUNCTION) {
        l_pop(L, 1);
        return;
    }
    l_pushinteger(L, static_cast<lua_Integer>(cqi));
    l_pushstring(L, trigger.c_str());
    if (l_pcall(L, 2, 0, 0) != 0) {
        const char* err = l_type(L, -1) == LUA_TSTRING ? l_checkstring(L, -1) : "(no message)";
        Log("[twdll] script event '%s': handler error: %s", trigger.c_str(), err);
        l_pop(L, 1);
    }
}

// Inserts the command or points its existing entry at script_event_dispatch.
bool register_script_event_command() {
    if (!resolve_campaign_command_api()) return false;
    twdll::TW_CampaignCommandTable* table = g_campaign_command_table_get();
    if (!table) return false;
    uint32_t id = 0;
    g_command_queue_id_ctor(&id, kScriptEventCommandName);
    if (twdll::TW_CampaignCommandPair* slot = table->find(id)) {
        const twdll::TW_CAString& name = slot->value.m_name;
        if (!name.m_data || std::strcmp(name.m_data, kScriptEventCommandName) != 0) {
            Log("[twdll] script event: command id 0x%08X is taken by '%s' - not registered",
                id, name.m_data ? name.m_data : "?");
            return false;
        }
        slot->value.m_dispatcher = &script_event_dispatch;
    } else {
        twdll::TW_CampaignCommandEntry entry = {};
        g_ca_string_ctor(&entry.m_name, kScriptEventCommandName);
        entry.m_version    = kScriptEventVersion;
        entry.m_dispatcher = &script_event_dispatch;
        entry.m_id         = id;
        g_campaign_command_table_set(table, &id, &entry);   // copies the entry
        g_ca_string_dtor(&entry.m_name);
        twdll::TW_CampaignCommandPair* added = table->find(id);
        if (!added || added->value.m_dispatcher != &script_event_dispatch) {
            Log("[twdll] script event: insert into the command registry failed");
            return false;
        }
    }
    g_script_event_id = id;
    g_script_event_on = true;
    Log("[twdll] script event: %s registered (id 0x%08X)", kScriptEventCommandName, id);
    return true;
}

void unregister_script_event_command() {
    if (!g_script_event_on) return;
    g_script_event_on = false;
    twdll::TW_CampaignCommandTable* table = g_campaign_command_table_get();
    twdll::TW_CampaignCommandPair* slot = table ? table->find(g_script_event_id) : nullptr;
    if (slot && slot->value.m_dispatcher == &script_event_dispatch) slot->value.m_dispatcher = nullptr;
    Log("[twdll] script event: command handler removed");
}

void clear_script_event_handler() {
    g_script_event_lua   = nullptr;
    g_script_event_lua_G = nullptr;
}

void remove_script_event() {
    unregister_script_event_command();
    clear_script_event_handler();
}

// The local command queue of the running campaign, or nullptr.
twdll::TW_CampaignCommandQueue* local_command_queue() {
    auto* model = static_cast<twdll::TW_CampaignModel*>(g_campaign_model);
    auto* env = model ? static_cast<twdll::TW_CampaignEnv*>(model->m_campaign_env) : nullptr;
    if (!env || env->m_campaign_model != model) return nullptr;
    return env->m_local_command_queue;
}
} // namespace

// Called for every Lua state that closes (main.cpp): drops the handler if it lived there.
void script_event_on_lua_state_closed(lua_State* L) {
    if (g_script_event_lua_G && lua_global_of(L) == g_script_event_lua_G) {
        clear_script_event_handler();
        Log("[twdll] script event: handler's Lua state closed - handler dropped");
    }
}

/***
Sets the Lua function that receives campaign script events, and turns the script event command
on (a function) or off (nil). Attila's version of Warhammer 3's UITriggerScriptEvent: an event sent
with TriggerCampaignScriptEvent runs this function on every machine of a multiplayer campaign, in
the same game tick, so the function may change the game (treasury, units, characters, diplomacy...)
without a desync. It must decide only from its arguments and the game state, never from things that
differ between machines (the local faction, the UI, the camera, Lua's own math.random).
The function receives (faction_cqi, trigger): the numbers and text given to
TriggerCampaignScriptEvent. It runs in the Lua state that called this function; set it from the
campaign script's main chunk or an event callback, not from inside a coroutine. Errors in it are
written to the twdll log. In multiplayer every player must set a handler; a machine without one
skips the event, and if the handler changes the game, that machine desyncs. Campaign only. Removed
when the campaign's Lua state is torn down; call it again on every campaign load.
@function SetScriptEventHandler
@tparam function|nil handler function(faction_cqi, trigger), or nil to turn script events off
@treturn boolean|nil true if script events are on, false if off, nil if the code was not found in this game build
@usage
twdll.world.SetScriptEventHandler(function(faction_cqi, trigger)
    if trigger == "my_mod_bonus" then
        local faction = scripting.game_interface:model():faction_for_command_queue_index(faction_cqi)
        scripting.game_interface:treasury_mod(faction:name(), 500)
    end
end)
*/
static int SetScriptEventHandler(lua_State* L) {
    const int type = l_type(L, 1);
    if (type != LUA_TFUNCTION && type != LUA_TNIL && type != LUA_TNONE) {
        Log("[twdll] SetScriptEventHandler: argument must be a function or nil");
        l_pushboolean(L, g_script_event_on);
        return 1;
    }
    if (!resolve_campaign_command_api()) {
        l_pushnil(L);
        return 1;
    }
    if (type == LUA_TFUNCTION) {
        l_pushvalue(L, 1);
        l_setfield(L, LUA_REGISTRYINDEX, kScriptEventHandlerKey.c_str());
        if (register_script_event_command()) {
            g_script_event_lua   = L;
            g_script_event_lua_G = lua_global_of(L);
        }
    } else {
        l_pushnil(L);
        l_setfield(L, LUA_REGISTRYINDEX, kScriptEventHandlerKey.c_str());
        remove_script_event();
    }
    l_pushboolean(L, g_script_event_on);
    return 1;
}

/***
Sends a campaign script event: Attila's version of Warhammer 3's
CampaignUI.TriggerCampaignScriptEvent. The event goes into this machine's command queue, like a
player's order, and the function set with SetScriptEventHandler runs with (faction_cqi, trigger)
on every machine of a multiplayer campaign in the same game tick (in single player, on this
machine). Use it in UI events (ComponentLClickUp, PanelOpenedCampaign...), which run only on the
machine where the player clicked: send the event there and make the game change in the handler.
The handler runs a moment later, not before this function returns. The faction cqi is not checked;
pass the local faction's cqi as Warhammer 3 does. Script events must be on (SetScriptEventHandler).
@function TriggerCampaignScriptEvent
@tparam number faction_cqi command queue index of the faction the event is for
@tparam string trigger text passed to the handler, at most 1024 bytes, no zero bytes
@treturn boolean|nil true if the event was queued, false if not (script events off, no campaign, queue full, bad arguments), nil if the code was not found in this game build
@usage
-- In a UI event (runs only on the clicking machine):
local faction = scripting.game_interface:model():world():faction_by_key(cm:get_local_faction())
twdll.world.TriggerCampaignScriptEvent(faction:command_queue_index(), "my_mod_bonus")
*/
static int TriggerCampaignScriptEvent(lua_State* L) {
    if (!resolve_campaign_command_api()) {
        l_pushnil(L);
        return 1;
    }
    if (l_type(L, 1) != LUA_TNUMBER || l_type(L, 2) != LUA_TSTRING) {
        Log("[twdll] TriggerCampaignScriptEvent: expected (faction_cqi, trigger)");
        l_pushboolean(L, false);
        return 1;
    }
    const uint32_t cqi = static_cast<uint32_t>(l_tointeger(L, 1));
    size_t len = 0;
    const char* trigger = l_checklstring(L, 2, &len);
    if (len > kScriptEventMaxTrigger || std::memchr(trigger, 0, len)) {
        Log("[twdll] TriggerCampaignScriptEvent: trigger too long (%u bytes) or contains a zero byte",
            static_cast<unsigned>(len));
        l_pushboolean(L, false);
        return 1;
    }
    twdll::TW_CampaignCommandQueue* queue = g_script_event_on ? local_command_queue() : nullptr;
    if (!queue) {
        Log("[twdll] TriggerCampaignScriptEvent: script events off or no campaign - '%s' not sent", trigger);
        l_pushboolean(L, false);
        return 1;
    }
    twdll::TW_CommandQueueData& q = queue->m_queue_data;
    const uint32_t total = kScriptEventHeaderSize + 6 + static_cast<uint32_t>(len);
    if (q.m_size > sizeof(q.m_data) || total > sizeof(q.m_data) - q.m_size) {
        Log("[twdll] TriggerCampaignScriptEvent: command queue full - '%s' not sent", trigger);
        l_pushboolean(L, false);
        return 1;
    }
    uint8_t* p = q.m_data + q.m_size;
    p[0]  = static_cast<uint8_t>(total);
    p[1]  = static_cast<uint8_t>(total >> 8);
    p[2]  = static_cast<uint8_t>(g_script_event_id >> 24);    // the id is stored big endian
    p[3]  = static_cast<uint8_t>(g_script_event_id >> 16);
    p[4]  = static_cast<uint8_t>(g_script_event_id >> 8);
    p[5]  = static_cast<uint8_t>(g_script_event_id);
    p[6]  = kScriptEventVersion;
    p[7]  = static_cast<uint8_t>(cqi);
    p[8]  = static_cast<uint8_t>(cqi >> 8);
    p[9]  = static_cast<uint8_t>(cqi >> 16);
    p[10] = static_cast<uint8_t>(cqi >> 24);
    p[11] = static_cast<uint8_t>(len);
    p[12] = static_cast<uint8_t>(len >> 8);
    std::memcpy(p + 13, trigger, len);
    q.m_size += total;
    l_pushboolean(L, true);
    return 1;
}

extern const luaL_Reg world_functions[] = {
    {"SetScriptEventHandler",       SetScriptEventHandler},
    {"TriggerCampaignScriptEvent",  TriggerCampaignScriptEvent},
    {"EnableThirdSkillLevelPip",    EnableThirdSkillLevelPip},
    {"ProtectGovernorsOnRegionTrade", ProtectGovernorsOnRegionTrade},
    {"EnableAiRecruitInArmyRegion", EnableAiRecruitInArmyRegion},
    {"EnableSettlementTileByBuildingCulture", EnableSettlementTileByBuildingCulture},
    {"AllowDisbandImmortalCharacters", AllowDisbandImmortalCharacters},
    {"SetCustomBattleDefaultMap",   SetCustomBattleDefaultMap},
    {"AllowGiftRegion",             AllowGiftRegion},
    {"GetGiftRegionState",          GetGiftRegionState},
    {"AllowCustomCampaignKeys",     AllowCustomCampaignKeys},
    {"IsCustomCampaignKeysAllowed", IsCustomCampaignKeysAllowed},
    {"GetMemoryAddress",    GetMemoryAddress},
    {"GetFactionCount",     GetFactionCount},
    {"GetMaxUnitsInArmy",   GetMaxUnitsInArmy},
    {"SetMaxUnitsInArmy",   SetMaxUnitsInArmy},
    {"GetMaxUnitsInNavy",   GetMaxUnitsInNavy},
    {"SetMaxUnitsInNavy",   SetMaxUnitsInNavy},
    {"GetReinforcementCap", GetReinforcementCap},
    {"SetReinforcementCap", SetReinforcementCap},
    {"GetMaxTraits",        GetMaxTraits},
    {"SetMaxTraits",        SetMaxTraits},
    {"SaveGame",            SaveGame},
    {"LoadGame",            LoadGame},
    {"ExitToMainMenu",      ExitToMainMenu},
    {"ExitGame",            ExitGame},
    {nullptr, nullptr}
};

// Uninstall hook and clear global pointers / restore engine defaults
void uninstall_world_hook() {
    if (g_orig_max_units_army != -1) {
        int* p = get_max_units_in_army();
        if (p) *p = g_orig_max_units_army;
        Log("[twdll] Restored max_units_army to %d", g_orig_max_units_army);
        g_orig_max_units_army = -1;
    }
    if (g_orig_max_units_navy != -1) {
        int* p = get_max_units_in_navy();
        if (p) *p = g_orig_max_units_navy;
        Log("[twdll] Restored max_units_navy to %d", g_orig_max_units_navy);
        g_orig_max_units_navy = -1;
    }
    if (g_orig_max_traits != -1) {
        auto* tweaker = find_engine_tweaker("max_traits", 10);
        if (tweaker) {
            tweaker->set_raw_value(static_cast<uint32_t>(g_orig_max_traits));
            Log("[twdll] Restored max_traits tweaker to %d", g_orig_max_traits);
        }
        g_orig_max_traits = -1;
    }
    set_reinforcement_cap(true, 0);
    restore_gift_region();
    // custom battle default map: kept on purpose, see SetCustomBattleDefaultMap
    remove_governor_hooks();
    remove_army_region_recruit();
    remove_building_culture_tiles();
    remove_disband_immortal_hooks();
    remove_skill_pip3();
    remove_script_event();

    if (world_ctor_addr) {
        MH_DisableHook(reinterpret_cast<void*>(world_ctor_addr));
        MH_RemoveHook(reinterpret_cast<void*>(world_ctor_addr));
        world_ctor_addr = 0;
    }
    g_world = nullptr;
    orig_world_ctor = nullptr;
}
