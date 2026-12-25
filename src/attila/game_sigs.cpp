#include "game_api.h"
#include "tw_types.h"
#include "../common/tw.h"
#include "../common/game_api.h"
#include "../common/log.h"
#include "../common/signature_scanner.h"
#include <windows.h>
#include <psapi.h>

// clang-format off
#define NEW_FACTION_LEADER_SIG  "83 EC ? 53 55 56 57 8B F9 8D 4C 24 ? 68 ? ? ? ? 8B B7 ? ? ? ? E8 ? ? ? ? 8D 44 24"
#define DISBAND_UNITS_SIG   "81 EC 98 00 00 00 33 C0"
#define FACTION_PROVINCE_MANAGER_SIG "53 56 8B F1 57 8D 8E ? ? ? ? E8 ? ? ? ? 8D 8E"
#define REINF_CAP_SIG   "8B 80 3C 01 00 00 89 46 28"
#define BATTLE_CTOR_SIG "83 EC 0C 53 55 8B 6C 24 ? 56 57 8B F9 8B 45"
#define BATTLE_DTOR_SIG "51 53 55 56 57 8B F9 8B B7 ? ? ? ? 85 F6"
#define SETTLEMENT_CB_INITIALIZE_SIG "83 EC 74 53 55 56 8B F1 33 DB"
// clang-format on

#define INSTANT_SET_RESEARCHED_SIG "56 FF 74 24 ? 8B F1 E8 ? ? ? ? 85 C0 74 ? 6A 00 FF 74 24"
#define RECORD_INDEX_SIG "83 EC 0C 53 8B D9 56 8B 74 24 ? 56 8D 4B ? E8 ? ? ? ? 85 C0 74 ? 8B 08 8B 43 ? EB ? 57 8B CE E8 ? ? ? ? 8D 4B ? 8B F8 E8 ? ? ? ? 68 ? ? ? ? 8D 4C 24 ? 8B F0 E8 ? ? ? ? 57 8D 44 24 ? 56 50 E8 ? ? ? ? 83 C4 0C 8D 4C 24 ? E8 ? ? ? ? 8B 4B ? 8B C1 5F 3B C8 73 ? 8B 43 ? 5E 5B 8B 04 88 83 C4 0C"
#define CONVERT_UNIT_SIG "53 8B 5C 24 08 55 56 57 8D 4B 34 E8 ? ? ? ? 8D 4B 30 E8 ? ? ? ? 8D 88 F0 10 00 00 E8 ? ? ? ? 8B 6C 24 1C 8D 48 18 FF 75 28"
#define CAMPAIGN_MODEL_MAX_UNITS_SIG "C7 05 ? ? ? ? 14 00 00 00 C7 05 ? ? ? ? 0E 00 00 00"
#define RESOLVE_PORTRAIT_PATH_SIG "83 EC 08 55 8B E9 56 83 BD 54 03 00 00 00 0F 84"
#define CA_STRING_ASSIGN_SIG "83 EC 0C 56 57 8B F9 8B 4C 24 18 8B F1 8D 56 01"
#define CA_UNISTRING_ASSIGN_SIG "56 8B 74 24 08 8B C6 57 8B F9 66 0F 1F 44 00 00 0F B7 10"
#define UPDATE_ART_SET_SIG "83 EC 30 53 56 57 8B 7C 24 40 8B D9 8B 37 8B 43 3C 89 44 24"
#define ADD_TRAIT_SIG "56 8B F1 8D 8E ? ? ? ? E8 ? ? ? ? 8B C8 E8 ? ? ? ? FF 74 24 ? 8B C8 E8 ? ? ? ? 85 C0 74 ? FF 74 24 ? 8B CE FF 74 24"
#define SET_EFFECT_LIST_SIG "83 EC 0C 53 55 8B D9 8D 4C 24"
#define GET_LOYALTY_SIG "83 EC 20 56 8B F1 57 8B 8E"
#define GET_LOYALTY_FACTORS_SIG "83 EC 08 53 55 8B D9 C6 44 24 ? ? 56 57 8D BB"
#define GET_FACTION_RECORD_SIG "8B 81 ? ? ? ? 85 C0 75 ? 81 C1 58 01 00 00"
#define REASSIGN_FACTION_SIG "83 EC 08 53 55 8B D9 C6 44 24 ? ? 56 57 8D 8B"
#define SPAWN_AGENT_SIG "81 EC 08 05 00 00 53 55"
#define MAKE_OCCUPATION_DECISION_SIG "81 EC 50 01 00 00 53 55 56 57 8B BC 24"
#define SAVE_GAME_SIG "81 EC FC 01 00 00 53 55 56 8B B4 24"
#define LOAD_GAME_SIG "83 EC 14 56 FF 74 24 ? 8B F1 C6 44 24"
#define LOOKUP_CAMPAIGN_TECH_SIG "53 8B 59 0C 55 56 33 F6 57 85 DB 74 1B 8B 79 10"
#define UPDATE_TECH_EFFECTS_SIG  "83 EC 30 53 8B D9 56 57 89 5C 24 0C 8D 4B 24 E8 ? ? ? ? 33 C9 89 4C 24"
#define GET_TWEAKER_MAP_SIG "64 A1 ? ? ? ? 83 EC 18 8B 0D ? ? ? ? 8B 0C 88 A1 ? ? ? ? 3B 81 ? ? ? ? 7F ? B8 ? ? ? ? 83 C4 18 C3 68 ? ? ? ? E8 ? ? ? ? 83 C4 04 83 3D ? ? ? ? FF 75 ? 57 68 ? ? ? ? 8D 4C 24 ? E8 ? ? ? ? 68 ? ? ? ? 8D 4C 24 ? E8 ? ? ? ? 8D 44 24 ? C7 05 ? ? ? ? 08 00 00 00"

#define RECRUIT_CHARACTER_ENTRY_IMPL_SIG "83 EC 20 53 8B 5C 24 ? 55 56 8B F1 8B 43"
#define KILL_INSTANT_AND_COMMANDED_UNIT_SIG "83 EC 24 56 8B F1 57 8D 8E"
// EMPIREBATTLE::UNIT::attack_behaviour_states_update(bool reset_choices) (thiscall, ret 4): sets the
// "allowed" behaviour bitset (+0x1fe0) and the "current" one (+0x1fe4). It clears the allowed bit of
// behaviour 0 (DEFEND = guard mode, so the toggle button is never built) and forces the current bit
// of behaviour 0 on at every call. Hooked by battle.EnableGuardModeToggle. The first 40 bytes
// (the rel32 of the call is wildcarded).
#define UNIT_BEHAVIOUR_STATES_UPDATE_SIG "53 56 57 8B F9 E8 ? ? ? ? 8B B7 E0 1F 00 00 8A D8 8B D6 83 CE 01 83 E2 FE 84 DB 0F 45 F2 89 B7 E0 1F 00 00"
// EMPIREBATTLE::UNIT::is_behaviour_allowed(behaviour) (thiscall, ret 4): tests the allowed bitset.
// Its only caller is UNIT::can_currently_use_behaviour (the toggle button state); the same code is
// the tail-jump target of BATTLE_UI_UNIT::can_use_behaviour_this_battle (the button is built only
// when every selected unit passes it). Hooked by battle.EnableGuardModeToggle.
#define UNIT_IS_BEHAVIOUR_ALLOWED_SIG "8B 54 24 04 B8 01 00 00 00 56 8B F1 8B CA 83 E1 1F C1 EA 05 D3 E0 85 84 96 E0 1F 00 00 5E 0F 95 C0 C2 04 00"
// EMPIREBATTLE::SQUAD_TASK_ATTACK_UNIT_MELEE::should_pursue_enemy(bool initial_pursuit) (thiscall,
// ret 4). Thrones of Britannia returns false here when the unit is in guard mode; Attila has no
// such check. Hooked by battle.EnableGuardModeToggle.
#define SQUAD_MELEE_SHOULD_PURSUE_SIG "53 55 56 57 8B F1 E8 ? ? ? ? 8B CE 8B E8 E8 ? ? ? ? 80 7E 65 00 8B F8 75 ? 80 BF 34 07 00 00 00 75 ? 80 BD 2C 07 00 00 00"
// EMPIREBATTLE::SQUAD_TASK_ATTACK_UNIT_MISSILE::should_intercept_target() (thiscall): true makes
// the missile unit move to get a shot. Thrones of Britannia adds "fired already on this order and
// in guard mode -> false". Hooked by battle.EnableGuardModeToggle.
#define SQUAD_MISSILE_SHOULD_INTERCEPT_SIG "56 8B F1 80 7E 31 00 75 ? 80 7E 32 00 75 ? E8 ? ? ? ? 8B 80 10 05 00 00 83 B8 5C 1B 00 00 09 74 ? 8B CE E8 ? ? ? ? 84 C0 75 ? B0 01 5E C3"
// EMPIREBATTLE::SQUAD_TASK_ATTACK_UNIT_MISSILE::FIRE_STATE::eval_edges(FSM*) (thiscall on the state,
// ret 4; the task is fsm - 0x18). Its first jne (rel32 at +0x19) jumps to "mov eax, &FSM::m_end_state".
// Hooked by battle.EnableGuardModeToggle so a guarded missile unit ends its order when its target is
// out of reach instead of firing on.
#define SQUAD_MISSILE_WAIT_STATE_EVAL_SIG "56 8B 74 24 08 8D 46 E8 F7 DE 1B F6 23 F0 8B CE E8 ? ? ? ? 84 C0 74 ? B8 ? ? ? ? 5E C2 04 00 8B CE E8 ? ? ? ? 84 C0 74 ? 8B 06 8B CE FF 50 74 5E C2 04 00 33 C0 5E C2 04 00"
#define SQUAD_MISSILE_PERFORM_STATE_EVAL_SIG "56 8B 74 24 08 8D 46 E8 F7 DE 1B F6 23 F0 8B CE E8 ? ? ? ? 84 C0 0F 85 ? ? ? ? 8B CE E8 ? ? ? ? 84 C0 0F 85 ? ? ? ? 8B CE E8 ? ? ? ? 8B CE 84 C0 74 ? 8B 06 FF 50 58 5E C2 04 00 E8 ? ? ? ? 8B CE 84 C0 74 ? 8B 06 FF 50 6C"
#define SQUAD_MISSILE_FIRE_STATE_EVAL_SIG "56 8B 74 24 08 8D 46 E8 F7 DE 1B F6 23 F0 8B CE E8 ? ? ? ? 84 C0 0F 85 ? ? ? ? 8B CE E8 ? ? ? ? 84 C0 0F 85 ? ? ? ? 8B CE E8 ? ? ? ? 84 C0 74 ? 8B 06 8B CE FF 50 58 5E C2 04 00 80 BE 74 01 00 00 00 74 ? 8B CE E8 ? ? ? ? 8B CE 84 C0 74 ? 8B 06 FF 50 58"
// UIDLL::BattleHealthBar value setter (thiscall, ret 8): SetValues(float current, float max). It
// clamps current to max, stores both in the bar (+0x44 / +0x48) and refreshes the fill when either
// changed. BattleHealthBar::OnUpdatePulse calls it with (men, full unit size) for the bar on a
// unit's flag (the unit_ID layout, use_hit_points = false).
#define BATTLE_HEALTH_BAR_SET_VALUES_SIG "51 F3 0F 10 44 24 08 F3 0F 10 4C 24 0C F3 0F 5D C1 56 8B F1 F3 0F 11 44 24 04 0F 2E 46 44 9F F6 C4 44 7A 0A"
#define UPDATE_CARD_INFO_SIG "56 8B F1 57 8B 8E AC 00 00 00 E8 ? ? ? ? 8B 7C 24 0C 84 C0 75 0F 8B 86 AC 00 00 00 8B 80 04 01 00 00"
// Tail of the function that maps a campaign key to its content (DLC) flag:
//   test al,al / jnz +4 / xor eax,eax / pop esi / ret / mov eax,0x80 ... / mov eax,0x20 ... / mov eax,1 / pop esi / ret
// Bytes 4-5 ("xor eax,eax", the "unknown key" result) are wildcards so an already
// patched game file (EB 10) is matched too.
#define CAMPAIGN_KEY_CONTENT_TAIL_SIG "84 C0 75 04 ? ? 5E C3 B8 80 00 00 00 5E C3 B8 20 00 00 00 5E C3 B8 01 00 00 00 5E C3"
// "Gift Region" diplomacy availability (both directions, called with giver/receiver factions).
// The 2-byte conditional jumps that world.AllowGiftRegion patches are wildcards, so an already
// patched process or file still matches.
#define GIFT_REGION_AVAILABILITY_SIG "83 EC 1C 53 56 8B 74 24 2C 33 DB 57 8B 7C 24 2C 89 5C 24 0C 38 9F 4C 08 00 00 74 4D 8B CF E8 ? ? ? ? 84 C0 ? ? 8B CE E8 ? ? ? ? 84 C0 ? ? 8B CE E8 ? ? ? ? 84 C0 ? ? 8B 8F 24 08 00 00 56 E8 ? ? ? ? 8B 40 10 39 58 10 74 18 56 8D 44 24 20 8B CF 50 E8 ? ? ? ? BB 01 00 00 00 83 78 04 00 75 55 80 BE 4C 08 00 00 00 74 53 8B CE E8 ? ? ? ? 84 C0 ? ? 8B CF E8 ? ? ? ? 84 C0 ? ? 8B CF E8 ? ? ? ? 84 C0 ? ? 8B 8E"
// Inside the giftable-region list builder: "receiver given? then only its listed regions".
#define GIFT_REGION_LIST_FILTER_SIG "8B BE 28 01 00 00 8D 4F 5C E8 ? ? ? ? 85 C0 75 6E 8D 4F 7C E8 ? ? ? ? 85 C0 75 62 8B 54 24 20 85 D2 ? ?"
// Custom battle setup: selects the default campaign map with
//   mov eax,[edi+0x80] / lea ecx,[esp+8] / push offset "main_attila_map" / mov esi,[eax+0x184] / call String ctor / ... / call select
// The pushed string address (+0x0B) is a wildcard so a repointed immediate still matches.
#define CUSTOM_BATTLE_DEFAULT_MAP_SIG "8B 87 80 00 00 00 8D 4C 24 08 68 ? ? ? ? 8B B0 84 01 00 00 E8 ? ? ? ? 8D 44 24 08 8B CE 50 E8"
// Allocates N MERCENARY_POOL_UNIT on the game heap (used by the pool vector push_back).
#define MERC_ALLOC_UNITS_SIG "8B 44 24 04 33 C9 85 C0 6A 00 0F 49 C8 6B C1 2C 50 E8 ? ? ? ? 83 C4 08 C3"
// Frees a block from the CA game heap (cdecl, one argument).
#define CA_FREE_SIG "83 EC 08 56 8B 74 24 10 85 F6 74 2C 8D 44 24 04 56 50 E8 ? ? ? ? 8B 4C 24 10 83 C4 08 FF 74 24 04 E8 ? ? ? ? A1"
// DIPLOMATIC_ACTION_TRADE_REGIONS::apply_action: carries out the regions of an accepted
// diplomacy deal (Gift Region, regions demanded or offered) via SETTLEMENT::on_diplomacy_traded.
#define REGION_TRADE_APPLY_SIG "51 53 55 56 8B F1 33 D2 33 DB 57 8B 4E 18 8B 6E 1C C1 E1 02 8D 04 29 C1 E9 02 3B E8 0F 47 CA 89 4C 24 10 85 C9 74 ? 8B CE E8 ? ? ? ? 8D 88 58 01 00 00"
// SETTLEMENT::handle_garrison_army_and_navy_pre_change_hands: destroys the garrison army and
// navy and kills their generals (the army's general is the governor living there).
#define SETTLEMENT_PRE_CHANGE_HANDS_SIG "56 8B F1 57 8D 8E B4 00 00 00 E8 ? ? ? ? 85 C0 74 ? 53 8D 8E B4 00 00 00 E8 ? ? ? ? 8D 88 B0 00 00 00 E8 ? ? ? ? 8D 8E B4 00 00 00"
// CHARACTER::kill_instant(death_type): an immortal character (CHARACTER+0x54C) gets
// DEATH_TYPE_CONVALESCING instead of the requested death type.
#define CHARACTER_KILL_INSTANT_SIG "56 8B 74 24 08 B8 08 00 00 00 57 8B F9 80 BF 4C 05 00 00 00 8D 8F ? ? ? ? 0F 45 F0 E8"
// UNIT::can_disband (thiscall, returns bool): among other checks it refuses a unit whose
// commander (UNIT+0x110) is immortal (CHARACTER+0x54C).
#define UNIT_CAN_DISBAND_SIG "56 57 8B F1 E8 ? ? ? ? 84 C0 0F 85 ? ? ? ? 8D 8E 10 01 00 00 E8 ? ? ? ? 85 C0 74 ? 8D 8E 10 01 00 00 E8 ? ? ? ? 80 B8 4C 05 00 00 00 0F 85"
// CCQ_DISBAND_UNIT command handler (cdecl), registered by name; runs the disband of the
// ordered units on every machine (the disband re-checks UNIT::can_disband per unit).
#define CCQ_DISBAND_UNIT_SIG "83 EC 18 55 8B 6C 24 20 8D 44 24 08 56 57 50 55 C7 44 24 20 00 00 00 00 C7 44 24 24 00 00 00 00 C7 44 24 28 00 00 00 00 E8 ? ? ? ? 8B 7C 24 18 83 C4 08 8B 74 24 1C"
// Campaign units panel: "can the selected units be disbanded" (sets the Disband button state).
#define UNITS_PANEL_CAN_DISBAND_SIG "83 EC 34 53 8B D9 89 5C 24 0C 83 BB 84 00 00 00 00 0F 84 ? ? ? ? A1 ? ? ? ? 85 C0 0F 84 ? ? ? ? 8B 80 54 0A 00 00 6A 06"
#define BATTLE_HEALTH_BAR_ON_UPDATE_PULSE_SIG "A1 ? ? ? ? 83 EC 48 8B 80 18 01 00 00 55 8B E9 80 B8 28 44 06 00 00"
// EMPIREBATTLE::BUILDING_PIECE::kill_all_entities_within_killzone: picking the piece's 2D
// collision outline by m_destruction_level_index (movzx ecx, [ebx+0x159]; cmp ecx, size;
// jae <use AABB>; ...). Thrones of Britannia uses index - 1 (clamped at 0) here.
#define KILLZONE_OUTLINE_INDEX_SIG "0F B6 8B 59 01 00 00 3B 8B C8 00 00 00 73 0E 8B 83 CC 00 00 00 8B 04 88 8B 70 08 EB 04 8B 74 24 5C"
// Same function: the man-on-a-fort-wall test "distance > 10 m -> stumble, else 90 % death".
// comiss xmm0, [10.0f] at +0x12; its m32 address at +0x15. ToB compares with 7.0.
#define KILLZONE_WALL_RADIUS_SIG "83 7F 18 00 0F 85 ? ? ? ? 84 DB 0F 84 ? ? ? ? 0F 2F 05 ? ? ? ? 0F 86 ? ? ? ? 8B 44 24 18 85 C0 75"
// EMPIREBATTLE::BUILDING_PIECE::set_destruction_level tail: "mov ecx, ebp; call
// kill_all_entities_within_killzone" at +0xC. ToB skips that call when the piece's building is a
// BBCT_FORT_TOWER (category 0x13).
#define KILLZONE_CALL_SIG "8B 4D 64 85 C9 74 05 80 39 00 75 07 8B CD E8 ? ? ? ? 8B 54 24 10 5F 5D 8B C2 5B 83 C4 44 C3"
// EMPIREBATTLE::BUILDING setup: the last store of the world matrix (movups [ebx+0xa4], xmm0),
// then the piece loop's "cmp [eax+0x80], esi" (piece count of the building description) at +0x7.
// EBX = the BUILDING. The matrix is complete here and no piece has been made from it yet.
#define BUILDING_WORLD_MATRIX_SET_SIG "0F 11 83 A4 00 00 00 39 B0 80 00 00 00 76 ? 0F 1F 40 00 8B 43 34 8B CB 6A 00 8B 80 84 00 00 00 FF 34 B0 E8 ? ? ? ? 8B 43 34 46 3B B0 80 00 00 00 72"
#define BUILDING_LITE_WORLD_MATRIX_SET_SIG "0F 11 47 4C 0F 10 44 24 70 0F 11 47 5C F3 0F 10 50 4C 0F 57 C0 0F 2F D0 76 12 F3 0F 58 15 ? ? ? ? 0F 2F C2 76 08 0F 57 D2 EB 0B"
// SHADOW_MAP_VIEW::update_shadow_near_far_distances: takes the depth analysis's range (+0x16c / +0x170 of the
// analysis view) into the shadow view's +0xc3c / +0xc40 when the camera moved (shadow_splits.cpp).
#define SHADOW_NEAR_FAR_UPDATE_SIG "83 EC 10 56 57 8B F9 8B 4F 58 E8 ? ? ? ? 8B F0 B9 ? ? ? ? F3 0F 10 86 6C 01 00 00 F3 0F 11 44 24 08 E8 ? ? ? ? F3 0F 10 87 3C 0C 00 00"
// The shadow rasterizers' bias setter (fn 0x117846d0, called only from fn 0x11784690 when a shadow rasterizer
// is created): writes g_new_slope_scale_depth_bias to +0x1c and g_new_depth_bias to +0x14 of the description
// passed on the stack (shadow_depth_clamp.cpp). The whole function, one match in 1.6.0.
#define SHADOW_RASTERIZER_BIAS_SIG "56 B9 ? ? ? ? E8 ? ? ? ? 8B 74 24 08 B9 ? ? ? ? D9 5E 1C E8 ? ? ? ? E8 ? ? ? ? 89 46 14 5E C2 04 00"
// Advice/encyclopedia component callback (thiscall, one stack argument): builds the encyclopedia
// address "/character/%S/%S" from the character at this+0x40 (campaign_ui_null_fixes.cpp). The whole
// first part of the function, one match in 1.6.0.
#define ADVICE_CHARACTER_PAGE_SIG "83 EC 18 56 57 8B F9 83 BF 8C 00 00 00 00 0F 84 ? ? ? ? 8B B7 9C 00 00 00 85 F6 74 ? 80 7E 68 00 74 ? 68 ? ? ? ? 8D 4C 24 0C E8 ? ? ? ? 8B 4F 40 81 C1 C8 01 00 00 E8"
// Campaign character info panel update: where the character's location text is read through the
// character's region and that region's province, without a null check (push 1 / call region of
// character / lea ecx,[eax+0x350] / call handle get / mov ecx,eax / call province name), followed by
// the game's own continuation (mov ecx,[esp+0x14]; or ecx,4) (campaign_ui_null_fixes.cpp).
#define CHAR_PANEL_REGION_NAME_SIG "6A 01 E8 ? ? ? ? 8D 88 50 03 00 00 E8 ? ? ? ? 8B C8 E8 ? ? ? ? 8B 4C 24 14 83 C9 04"
// Faction loader (fn 0x106ca3c0): the army and navy legacy pools are loaded here (reader values at
// +0x1A, army pool at +0x27, navy pool at +0x40), before the faction key is read
// (legacy_traditions_load_fix.cpp). One match in 1.6.0.
#define FACTION_LOAD_LEGACY_POOLS_SIG "8B 8C 24 F4 04 00 00 8D 87 7C 0D 00 00 89 84 24 A0 04 00 00 C7 00 00 00 00 00 E8 ? ? ? ? 50 57 8D 8F 80 0D 00 00 E8 ? ? ? ? 8B 8C 24 F4 04 00 00 E8 ? ? ? ? 50 57 8D 8F 94 0D 00 00 E8"
// Faction loader: reads the faction key (+0x2B), looks its database record up (+0x4B, +0x52, +0x61)
// and stores it in FACTION +0x800 (legacy_traditions_load_fix.cpp). One match in 1.6.0.
#define FACTION_LOAD_KEY_READ_SIG "8B 8C 24 F4 04 00 00 E8 ? ? ? ? 8B F8 8D 8C 24 18 04 00 00 89 BC 24 D0 04 00 00 E8 ? ? ? ? 8D 84 24 18 04 00 00 8B CF 50 E8 ? ? ? ? 8D 8C 24 18 04 00 00 E8 ? ? ? ? 85 C0 0F 84 ? ? ? ? 8B 8C 24 F0 04 00 00 E8 ? ? ? ? 8B C8 E8 ? ? ? ? 8D 8C 24 18 04 00 00 51 8B C8 E8 ? ? ? ? 8B B4 24 E8 04 00 00 89 84 24 FC 04 00 00 89 86 00 08 00 00"
// Military force legacy loader (fn 0x10b5b1c0): stores its owner at +0x148 and calls the skill loader
// for its traditions at +0x1A (legacy_traditions_load_fix.cpp). One match in 1.6.0.
#define LEGACY_LOAD_SKILLS_SIG "8B 4C 24 4C 89 BB 48 01 00 00 E8 ? ? ? ? 8B F8 8D 4B 0C 8B 44 24 48 50 57 E8"
// Imposter generator (fn 0x119137e0): the end of the measured-box branch; at +0x0B (cmp [esp+0x78], 0) all
// branches meet with the sprite's box in the frame (imposter_boxes.cpp). One match in 1.6.0.
#define IMPOSTER_BOX_CHOSEN_SIG "F3 0F 10 40 14 F3 0F 11 44 24 74 83 7C 24 78 00 74 59 8B 46 1C 8B 4C 24 34 8B 4C 01 04 85 C9 74"
// Imposter generator: sets the sprite camera's depth range, 1/1005 at +0x07 and 5/1005 at +0x33
// (imposter_boxes.cpp). One match in 1.6.0.
#define IMPOSTER_DEPTH_RANGE_SIG "C7 84 24 E8 01 00 00 ? ? ? ? C7 84 24 F8 01 00 00 00 00 00 00 C7 84 24 CC 01 00 00 00 00 00 00 C7 84 24 DC 01 00 00 00 00 00 00 C7 84 24 EC 01 00 00 ? ? ? ? C7 84 24 FC 01 00 00 00 00 80 3F"
// Sprite draw (fn 0x11906fa0): loads the queued sprite's position and its IMPOSTER_ENTRY; at +0x1A
// (mov ecx, [esi+0x20]) the ground height is in xmm0 and the entry in edx (imposter_boxes.cpp). One match in 1.6.0.
#define IMPOSTER_DRAW_GROUND_SIG "8B 0E 8B 87 34 01 00 00 F3 0F 10 5E 04 F3 0F 10 46 08 F3 0F 10 66 0C 8B 14 88 8B 4E 20 C1 E1 04 2B 4E 20 83 7A 2C 03"
// ENTITY_TRACKER update (fn 0x104567e0): calls the unit's animation type function; at +0x08
// (mov [esp+0x15c], eax) it has returned (imposter_boxes.cpp). One match in 1.6.0.
#define IMPOSTER_ANIMATION_TYPE_SIG "8B 80 F0 00 00 00 FF D0 89 84 24 5C 01 00 00 3D 07 08 00 00 74 68 8B 96 CC 00 00 00 3B 42 28"
// CAI recruitment location search: turns the chosen province into the region the army must
// stand in (push [esp+0x44] / push [esi] / call first-owned-region / add esp,8 / mov ecx,eax /
// call region-of / ...). The army is at [esp+0x88] in this frame (read again at +0x2A).
// The second call (+0x10) is redirected by world.EnableAiRecruitInArmyRegion.
// SkillTreeEntry updater (UIDLL): sets the level pips of a skill card with two calls of the pip
// setter (push 1 / mov ecx,edi / call setter ; push 2 / mov ecx,edi / call setter), then tests
// the card state. The setter looks up the component "level<n>" and activates it when the skill
// level is >= n. The second call (+0x0D) is redirected by world.EnableThirdSkillLevelPip.
#define SKILL_PIP_SIG "6A 01 8B CF E8 ? ? ? ? 6A 02 8B CF E8 ? ? ? ? 80 7B 08 00 74 3F"
// Settlement battle tile groups (fn +b7dcc0): mov ecx,ebp / call settlement-owner / mov ecx,eax /
// call faction-subculture / mov [esp+0x54],eax / test eax,eax / je / mov ecx,ebp / call
// main-building-level / ... ebp holds the settlement. The names level<N>_<subculture>,
// level<N>_<culture>, <subculture> and <culture> are built from the subculture this call returns.
// The subculture call (+0x09) is redirected by world.EnableSettlementTileByBuildingCulture.
#define SETTLEMENT_TILE_SUBCULTURE_SIG "8B CD E8 ? ? ? ? 8B C8 E8 ? ? ? ? 89 44 24 54 85 C0 0F 84 ? ? ? ? 8B CD E8 ? ? ? ? 8B 55 00 8B CD 8B F8 FF 52 14"
// SETTLEMENT owner lookup (thiscall, ecx = settlement): region [+0x134], primary slot of the
// region's slot list [+0x144] (call at +0x0F: the primary-slot finder, thiscall, ecx = slot list),
// the slot's building [+0x1CC]->[+0x10], the building's owner.
#define SETTLEMENT_OWNER_SIG "56 8B F1 8B 86 34 01 00 00 8B 88 44 01 00 00 E8 ? ? ? ? 85 C0 74 ? 8B 88 CC 01 00 00 E8 ? ? ? ? 85 C0 74 ? 8B C8 5E E9"
#define AI_RECRUIT_REGION_PICK_SIG "FF 74 24 44 FF 36 E8 ? ? ? ? 83 C4 08 8B C8 E8 ? ? ? ? 8B 4E 04 89 4C 24 18 8B 4E 0C 89 4C 24 4C 8B 4E 08 89 4C 24 48 8B 8C 24 88 00 00 00"
// EMPIREBATTLE::UNIT::calculate_engine_hit_points(card32& current, card32& max) (thiscall):
// current = surviving artillery pieces' hit points, max = initial pieces x full hit points.
// UIDLL::HudClanButton::Initialise (vtable slot 1): clears the cached image path (+0x30),
// resets +0x3C and calls the faction-flag image setter below.
#define HUD_CLAN_BUTTON_INIT_SIG "56 8B F1 68 ? ? ? ? 8D 4E 30 E8 ? ? ? ? 8B CE C6 46 3C 00 E8"
// Faction-flag button image setter (thiscall, no args): builds "<local faction flag>\mon_64.png"
// from FACTION+0x9A4 and sets it as image 2 of the callback's component.
#define HUD_FACTION_FLAG_SET_IMAGE_SIG "83 EC 18 53 56 57 8B 3D ? ? ? ? 8B D9 85 FF 74 ? 8B CF E8 ? ? ? ? 68 ? ? ? ? 8D 4C 24 10"
#define UNIT_CALC_ENGINE_HIT_POINTS_SIG "53 8B 5C 24 08 56 8B F1 8B 46 20 8B 80 88 00 00 00 C7 03 00 00 00 00 85 C0 75 0F 8B 44 24 10 5E 5B C7 00 00 00 00 00 C2 08 00 8B 46 20 55 57 33 FF 8B 80 88 00 00 00 8B 40 44 8B 68 68 E8"

FnNewFactionLeader g_new_faction_leader = nullptr;
FnDisbandUnits     g_disband_units       = nullptr;
HMODULE            g_empire_module        = nullptr;
#define GET_CHARACTER_MAP_PIECE_SIG "51 8D 44 24 ? 50 E8 ? ? ? ? 59 C3 CC CC CC 53"

FnFactionProvinceManager g_faction_province_manager = nullptr;
FnResolvePortraitPath    g_resolve_portrait_path    = nullptr;
FnCaStringAssign         g_ca_string_assign         = nullptr;
FnCaUniStringAssign      g_ca_unistring_assign      = nullptr;
FnUpdateArtSet           g_update_art_set           = nullptr;
FnRecruitCharacterEntryImpl g_recruit_character_entry_impl = nullptr;
FnGetCharacterMapPiece   g_get_character_map_piece  = nullptr;
FnKillInstantAndCommandedUnit g_kill_instant_and_commanded_unit = nullptr;
uintptr_t          g_reinf_cap_insn_addr = 0;
uintptr_t          g_battle_ctor_addr    = 0;
uintptr_t          g_battle_dtor_addr    = 0;
uintptr_t          g_settlement_cb_initialize_addr = 0;
uintptr_t          g_make_occupation_decision_addr = 0;
uintptr_t          g_update_card_info_addr = 0;
uintptr_t          g_battle_health_bar_set_values_addr = 0;
uintptr_t          g_unit_behaviour_states_update_addr = 0;
uintptr_t          g_unit_is_behaviour_allowed_addr = 0;
uintptr_t          g_squad_melee_should_pursue_addr = 0;
uintptr_t          g_squad_missile_should_intercept_addr = 0;
uintptr_t          g_squad_missile_fire_eval_addr = 0;
uintptr_t          g_squad_missile_wait_eval_addr = 0;
uintptr_t          g_squad_missile_perform_eval_addr = 0;
uintptr_t          g_battle_health_bar_on_update_pulse_addr = 0;
uintptr_t          g_unit_calc_engine_hit_points_addr = 0;
uintptr_t          g_killzone_outline_index_addr = 0;
uintptr_t          g_killzone_wall_radius_addr = 0;
uintptr_t          g_killzone_call_addr = 0;
uintptr_t          g_building_world_matrix_set_addr = 0;
uintptr_t          g_building_lite_world_matrix_set_addr = 0;
uintptr_t          g_shadow_near_far_update_addr = 0;
uintptr_t          g_shadow_rasterizer_bias_addr = 0;
uintptr_t          g_advice_character_page_addr = 0;
uintptr_t          g_char_panel_region_name_addr = 0;
uintptr_t          g_faction_load_legacy_pools_addr = 0;
uintptr_t          g_faction_load_key_read_addr = 0;
uintptr_t          g_legacy_load_skills_addr = 0;
uintptr_t          g_imposter_box_chosen_addr = 0;
uintptr_t          g_imposter_depth_range_addr = 0;
uintptr_t          g_imposter_draw_ground_addr = 0;
uintptr_t          g_imposter_animation_type_addr = 0;
uintptr_t          g_campaign_key_content_tail_addr = 0;
uintptr_t          g_gift_region_availability_addr = 0;
uintptr_t          g_gift_region_list_filter_addr = 0;
uintptr_t          g_custom_battle_default_map_addr = 0;
FnMercAllocUnits   g_merc_alloc_units = nullptr;
FnCaFree           g_ca_free = nullptr;
uintptr_t          g_region_trade_apply_addr = 0;
uintptr_t          g_settlement_pre_change_hands_addr = 0;
uintptr_t          g_character_kill_instant_addr = 0;
uintptr_t          g_ai_recruit_region_pick_addr = 0;
uintptr_t          g_settlement_tile_subculture_addr = 0;
uintptr_t          g_settlement_owner_addr = 0;
uintptr_t          g_unit_can_disband_addr = 0;
uintptr_t          g_ccq_disband_unit_addr = 0;
uintptr_t          g_units_panel_can_disband_addr = 0;
uintptr_t          g_skill_pip_site_addr = 0;
uintptr_t          g_hud_clan_button_init_addr = 0;
FnHudFactionFlagSetImage g_hud_faction_flag_set_image = nullptr;
static uintptr_t   g_max_units_init_insn_addr = 0;
static int*        g_max_units_in_army = nullptr;
static int*        g_max_units_in_navy = nullptr;
using FnGetTweakerMap = twdll::TW_TweakerMap*(__cdecl*)();
FnGetTweakerMap    g_get_tweaker_map = nullptr;
twdll::TW_TweakerMap* g_tweaker_map = nullptr;

FnInstantSetResearched g_instant_set_researched = nullptr;
FnLookupCampaignTech   g_lookup_campaign_tech   = nullptr;
FnUpdateTechEffects    g_update_tech_effects    = nullptr;
FnRecordIndex          g_record_index           = nullptr;
FnConvertUnit          g_convert_unit           = nullptr;
FnAddTrait             g_add_trait              = nullptr;
FnSetEffectList        g_set_effect_list        = nullptr;
FnGetLoyalty           g_get_loyalty            = nullptr;
FnGetLoyaltyFactors    g_get_loyalty_factors    = nullptr;
FnGetFactionRecord     g_get_faction_record     = nullptr;
FnReassignFaction      g_reassign_faction       = nullptr;
FnSpawnAgent           g_spawn_agent            = nullptr;
FnSaveGame             g_save_game              = nullptr;
FnLoadGame             g_load_game              = nullptr;

int* get_max_units_in_army() {
    if (!g_max_units_in_army && g_max_units_init_insn_addr) {
        g_max_units_in_army = *reinterpret_cast<int**>(g_max_units_init_insn_addr + 2);
        g_max_units_in_navy = *reinterpret_cast<int**>(g_max_units_init_insn_addr + 12);
        Log("[twdll] Resolved max_units_army @ 0x%08X (val: %d), max_units_navy @ 0x%08X (val: %d)",
            reinterpret_cast<uintptr_t>(g_max_units_in_army), g_max_units_in_army ? *g_max_units_in_army : 0,
            reinterpret_cast<uintptr_t>(g_max_units_in_navy), g_max_units_in_navy ? *g_max_units_in_navy : 0);
    }
    return g_max_units_in_army;
}

int* get_max_units_in_navy() {
    if (!g_max_units_in_navy && g_max_units_init_insn_addr) {
        g_max_units_in_army = *reinterpret_cast<int**>(g_max_units_init_insn_addr + 2);
        g_max_units_in_navy = *reinterpret_cast<int**>(g_max_units_init_insn_addr + 12);
        Log("[twdll] Resolved max_units_army @ 0x%08X (val: %d), max_units_navy @ 0x%08X (val: %d)",
            reinterpret_cast<uintptr_t>(g_max_units_in_army), g_max_units_in_army ? *g_max_units_in_army : 0,
            reinterpret_cast<uintptr_t>(g_max_units_in_navy), g_max_units_in_navy ? *g_max_units_in_navy : 0);
    }
    return g_max_units_in_navy;
}

twdll::TW_ITweaker* find_engine_tweaker(const char* name, size_t len) {
    if (!g_tweaker_map && g_get_tweaker_map) {
        g_tweaker_map = g_get_tweaker_map();
        Log("[twdll] Resolved global tweaker map @ 0x%08X (capacity: %u)",
            reinterpret_cast<uintptr_t>(g_tweaker_map),
            g_tweaker_map ? g_tweaker_map->m_capacity : 0);
    }
    if (!g_tweaker_map || !name || len == 0) return nullptr;
    std::wstring wname = tw_utf8_to_wide(name, len);
    return g_tweaker_map->find(wname.c_str(), wname.length());
}

void refresh_settlements_display() {
    auto* tweaker = find_engine_tweaker("force_settlement_refresh", 24);
    if (tweaker) {
        tweaker->set_raw_value(1);
        Log("[twdll] Triggered full settlement display refresh via tweaker");
    } else {
        Log("[twdll] WARNING: force_settlement_refresh tweaker not resolved");
    }
}

const TW_GameSigInfo g_game_signatures[] = {
    {"CHARACTER_DETAILS::portrait_path", (void**)&g_resolve_portrait_path, RESOLVE_PORTRAIT_PATH_SIG},
    {"CA::String::operator=",           (void**)&g_ca_string_assign,      CA_STRING_ASSIGN_SIG},
    {"CA::UniString::operator=",        (void**)&g_ca_unistring_assign,   CA_UNISTRING_ASSIGN_SIG},
    {"CHARACTER_DETAILS_ART_SET_INFO::update_art_set", (void**)&g_update_art_set, UPDATE_ART_SET_SIG},
    {"FACTION::new_faction_leader",     (void**)&g_new_faction_leader, NEW_FACTION_LEADER_SIG},
    {"UNIT::disband_units",             (void**)&g_disband_units,      DISBAND_UNITS_SIG},
    {"REGION::faction_province_manager", (void**)&g_faction_province_manager, FACTION_PROVINCE_MANAGER_SIG},
    {"REINFORCEMENTS_MANAGER::max_units_load", (void**)&g_reinf_cap_insn_addr, REINF_CAP_SIG},
    {"EMPIREBATTLE::MANAGER::ctor",            (void**)&g_battle_ctor_addr,    BATTLE_CTOR_SIG},
    {"EMPIREBATTLE::MANAGER::dtor",            (void**)&g_battle_dtor_addr,    BATTLE_DTOR_SIG},
    {"CampaignSettlementCallback::Initialize", (void**)&g_settlement_cb_initialize_addr, SETTLEMENT_CB_INITIALIZE_SIG},
    {"FACTION_TECHNOLOGY_MANAGER::instant_set_researched", (void**)&g_instant_set_researched, INSTANT_SET_RESEARCHED_SIG},
    {"FACTION_TECHNOLOGY_MANAGER::lookup_tech",            (void**)&g_lookup_campaign_tech,   LOOKUP_CAMPAIGN_TECH_SIG},
    {"FACTION_TECHNOLOGY_MANAGER::update_effect_list",      (void**)&g_update_tech_effects,    UPDATE_TECH_EFFECTS_SIG},
    {"DATABASE_TABLE::record_index",                       (void**)&g_record_index,           RECORD_INDEX_SIG},
    {"UNIT::convert_unit",                                 (void**)&g_convert_unit,           CONVERT_UNIT_SIG},
    {"CAMPAIGN_MODEL::max_units_init",                     (void**)&g_max_units_init_insn_addr, CAMPAIGN_MODEL_MAX_UNITS_SIG},
    {"CHARACTER::add_trait",                               (void**)&g_add_trait,              ADD_TRAIT_SIG},
    {"CHARACTER_TRAITS::set_effect_list",                  (void**)&g_set_effect_list,         SET_EFFECT_LIST_SIG},
    {"CHARACTER::get_loyalty",                             (void**)&g_get_loyalty,            GET_LOYALTY_SIG},
    {"CHARACTER::get_loyalty_factors",                     (void**)&g_get_loyalty_factors,    GET_LOYALTY_FACTORS_SIG},
    {"FACTION::get_faction_record",                        (void**)&g_get_faction_record,     GET_FACTION_RECORD_SIG},
    {"CHARACTER::reassign_faction",                        (void**)&g_reassign_faction,       REASSIGN_FACTION_SIG},
    {"CHARACTER_RECRUITMENT_POOL::spawn_agent",            (void**)&g_spawn_agent,            SPAWN_AGENT_SIG},
    {"CAI_DECISION::make_occupation_decision",             (void**)&g_make_occupation_decision_addr, MAKE_OCCUPATION_DECISION_SIG},
    {"CAMPAIGN_ENV::save_game",                            (void**)&g_save_game,              SAVE_GAME_SIG},
    {"CAMPAIGN_ENV::load_game",                            (void**)&g_load_game,              LOAD_GAME_SIG},
    {"UTILITYDLL::get_tweaker_map",                        (void**)&g_get_tweaker_map,        GET_TWEAKER_MAP_SIG},
    {"CHARACTER_RECRUITMENT_POOL_MANAGER::recruit_character_entry_impl", (void**)&g_recruit_character_entry_impl, RECRUIT_CHARACTER_ENTRY_IMPL_SIG},
    {"CHARACTER::get_map_piece",                           (void**)&g_get_character_map_piece, GET_CHARACTER_MAP_PIECE_SIG},
    {"CHARACTER::kill_instant_and_commanded_unit",         (void**)&g_kill_instant_and_commanded_unit, KILL_INSTANT_AND_COMMANDED_UNIT_SIG},
    {"UIDLL::BattleLandUnitCardStyle::update_information_changed", (void**)&g_update_card_info_addr, UPDATE_CARD_INFO_SIG},
    {"EMPIREBATTLE::UNIT::attack_behaviour_states_update", (void**)&g_unit_behaviour_states_update_addr, UNIT_BEHAVIOUR_STATES_UPDATE_SIG},
    {"EMPIREBATTLE::UNIT::is_behaviour_allowed",           (void**)&g_unit_is_behaviour_allowed_addr, UNIT_IS_BEHAVIOUR_ALLOWED_SIG},
    {"EMPIREBATTLE::SQUAD_TASK_ATTACK_UNIT_MELEE::should_pursue_enemy",       (void**)&g_squad_melee_should_pursue_addr, SQUAD_MELEE_SHOULD_PURSUE_SIG},
    {"EMPIREBATTLE::SQUAD_TASK_ATTACK_UNIT_MISSILE::should_intercept_target", (void**)&g_squad_missile_should_intercept_addr, SQUAD_MISSILE_SHOULD_INTERCEPT_SIG},
    {"EMPIREBATTLE::SQUAD_TASK_ATTACK_UNIT_MISSILE::FIRE_STATE::eval_edges", (void**)&g_squad_missile_fire_eval_addr, SQUAD_MISSILE_FIRE_STATE_EVAL_SIG},
    {"EMPIREBATTLE::SQUAD_TASK_ATTACK_UNIT_MISSILE::WAIT_FOR_CAN_SHOOT_TEST_STATE::eval_edges", (void**)&g_squad_missile_wait_eval_addr, SQUAD_MISSILE_WAIT_STATE_EVAL_SIG},
    {"EMPIREBATTLE::SQUAD_TASK_ATTACK_UNIT_MISSILE::PERFORM_CAN_SHOOT_TEST_STATE::eval_edges", (void**)&g_squad_missile_perform_eval_addr, SQUAD_MISSILE_PERFORM_STATE_EVAL_SIG},
    {"UIDLL::BattleHealthBar value setter",                (void**)&g_battle_health_bar_set_values_addr, BATTLE_HEALTH_BAR_SET_VALUES_SIG},
    {"UIDLL::BattleHealthBar::OnUpdatePulse",              (void**)&g_battle_health_bar_on_update_pulse_addr, BATTLE_HEALTH_BAR_ON_UPDATE_PULSE_SIG},
    {"EMPIREBATTLE::UNIT::calculate_engine_hit_points",    (void**)&g_unit_calc_engine_hit_points_addr, UNIT_CALC_ENGINE_HIT_POINTS_SIG},
    {"BUILDING_PIECE::kill_all_entities_within_killzone (outline index)", (void**)&g_killzone_outline_index_addr, KILLZONE_OUTLINE_INDEX_SIG},
    {"BUILDING_PIECE::kill_all_entities_within_killzone (wall radius)",   (void**)&g_killzone_wall_radius_addr, KILLZONE_WALL_RADIUS_SIG},
    {"BUILDING_PIECE::set_destruction_level (kill zone call)", (void**)&g_killzone_call_addr, KILLZONE_CALL_SIG},
    {"campaign_key_to_content_flag (tail)",                (void**)&g_campaign_key_content_tail_addr, CAMPAIGN_KEY_CONTENT_TAIL_SIG},
    {"diplomacy gift_region availability",                 (void**)&g_gift_region_availability_addr, GIFT_REGION_AVAILABILITY_SIG},
    {"diplomacy gift_region list filter",                  (void**)&g_gift_region_list_filter_addr, GIFT_REGION_LIST_FILTER_SIG},
    {"custom battle default campaign map",                 (void**)&g_custom_battle_default_map_addr, CUSTOM_BATTLE_DEFAULT_MAP_SIG},
    {"MERCENARY_POOL_UNIT allocate",                       (void**)&g_merc_alloc_units, MERC_ALLOC_UNITS_SIG},
    {"CA heap free",                                       (void**)&g_ca_free, CA_FREE_SIG},
    {"DIPLOMATIC_ACTION_TRADE_REGIONS::apply_action",      (void**)&g_region_trade_apply_addr, REGION_TRADE_APPLY_SIG},
    {"SETTLEMENT::handle_garrison_army_and_navy_pre_change_hands", (void**)&g_settlement_pre_change_hands_addr, SETTLEMENT_PRE_CHANGE_HANDS_SIG},
    {"CHARACTER::kill_instant",                            (void**)&g_character_kill_instant_addr, CHARACTER_KILL_INSTANT_SIG},
    {"CAI recruitment location: province to region",      (void**)&g_ai_recruit_region_pick_addr, AI_RECRUIT_REGION_PICK_SIG},
    {"settlement battle tile groups: owner subculture",   (void**)&g_settlement_tile_subculture_addr, SETTLEMENT_TILE_SUBCULTURE_SIG},
    {"SETTLEMENT owner lookup",                            (void**)&g_settlement_owner_addr, SETTLEMENT_OWNER_SIG},
    {"UNIT::can_disband",                                  (void**)&g_unit_can_disband_addr, UNIT_CAN_DISBAND_SIG},
    {"CCQ_DISBAND_UNIT command handler",                   (void**)&g_ccq_disband_unit_addr, CCQ_DISBAND_UNIT_SIG},
    {"units panel can-disband-selection check",            (void**)&g_units_panel_can_disband_addr, UNITS_PANEL_CAN_DISBAND_SIG},
    {"EMPIREBATTLE::BUILDING setup (world matrix set)",    (void**)&g_building_world_matrix_set_addr, BUILDING_WORLD_MATRIX_SET_SIG},
    {"EMPIREBATTLE::BUILDING_LITE ctor (world matrix set)", (void**)&g_building_lite_world_matrix_set_addr, BUILDING_LITE_WORLD_MATRIX_SET_SIG},
    {"SHADOW_MAP_VIEW::update_shadow_near_far_distances",  (void**)&g_shadow_near_far_update_addr, SHADOW_NEAR_FAR_UPDATE_SIG},
    {"Shadow rasterizer bias setter",                       (void**)&g_shadow_rasterizer_bias_addr, SHADOW_RASTERIZER_BIAS_SIG},
    {"Advice component: character encyclopedia page",       (void**)&g_advice_character_page_addr, ADVICE_CHARACTER_PAGE_SIG},
    {"Character info panel: location through region",       (void**)&g_char_panel_region_name_addr, CHAR_PANEL_REGION_NAME_SIG},
    {"Faction loader: legacy pools",                         (void**)&g_faction_load_legacy_pools_addr, FACTION_LOAD_LEGACY_POOLS_SIG},
    {"Faction loader: faction key read",                     (void**)&g_faction_load_key_read_addr, FACTION_LOAD_KEY_READ_SIG},
    {"Military force legacy loader: traditions",             (void**)&g_legacy_load_skills_addr, LEGACY_LOAD_SKILLS_SIG},
    {"Imposter generator: box chosen",                       (void**)&g_imposter_box_chosen_addr, IMPOSTER_BOX_CHOSEN_SIG},
    {"Imposter generator: depth range",                      (void**)&g_imposter_depth_range_addr, IMPOSTER_DEPTH_RANGE_SIG},
    {"Imposter draw: ground height",                        (void**)&g_imposter_draw_ground_addr, IMPOSTER_DRAW_GROUND_SIG},
    {"ENTITY_TRACKER: sprite animation type",               (void**)&g_imposter_animation_type_addr, IMPOSTER_ANIMATION_TYPE_SIG},
    {"UIDLL::SkillTreeEntry level pip calls",              (void**)&g_skill_pip_site_addr, SKILL_PIP_SIG},
    {"UIDLL::HudClanButton::Initialise",                   (void**)&g_hud_clan_button_init_addr, HUD_CLAN_BUTTON_INIT_SIG},
    {"UIDLL::HudClanButton faction flag set image",        (void**)&g_hud_faction_flag_set_image, HUD_FACTION_FLAG_SET_IMAGE_SIG},
    {nullptr, nullptr, nullptr}
};

// ---- Campaign command registry --------------------------------------------------------
// Every campaign command (CCQ_*) is registered by a static initializer of the same shape:
//   push name / mov ecx, &id / call COMMAND_QUEUE_ID ctor / ... / call commands() /
//   push name / lea ecx, [esp+8] / mov esi, eax / call CA::String ctor / push name /
//   lea ecx, [esp+0x1C] / mov [esp+0x14], 0 (version) / mov [esp+0x18], dispatcher /
//   call COMMAND_QUEUE_ID ctor / lea eax, [esp+4] / mov ecx, esi / push eax / push &id /
//   call HashTableNoRemove::set / lea ecx, [esp+4] / call CA::String dtor
// The 200 initializers of Attila 1.6.0 all match this pattern and call the same five
// functions. The site is anchored on the push of the "CCQ_SET_UNIT_CUSTOM_NAME" string, so the
// match is unique; the five callees are read from their call instructions.
#define CAMPAIGN_COMMAND_REGISTRATION_ANCHOR "CCQ_SET_UNIT_CUSTOM_NAME"
#define CAMPAIGN_COMMAND_REGISTRATION_SIG "68 ? ? ? ? B9 ? ? ? ? E8 ? ? ? ? A1 ? ? ? ? 51 8B CC 89 01 E8 ? ? ? ? 83 C4 04 E8 ? ? ? ? 68 ? ? ? ? 8D 4C 24 08 8B F0 E8 ? ? ? ? 68 ? ? ? ? 8D 4C 24 1C C7 44 24 14 00 00 00 00 C7 44 24 18 ? ? ? ? E8 ? ? ? ? 8D 44 24 04 8B CE 50 68 ? ? ? ? E8 ? ? ? ? 8D 4C 24 04 E8"
constexpr size_t kRegistrationSiteSize = 0x6E;   // through the rel32 of the String dtor call
constexpr size_t kCallIdCtor     = 0x0A;          // E8 offsets inside the site
constexpr size_t kCallTableGet   = 0x21;
constexpr size_t kCallStringCtor = 0x31;
constexpr size_t kCallTableSet   = 0x60;
constexpr size_t kCallStringDtor = 0x69;

FnCommandQueueIdCtor      g_command_queue_id_ctor      = nullptr;
FnCampaignCommandTableGet g_campaign_command_table_get = nullptr;
FnCampaignCommandTableSet g_campaign_command_table_set = nullptr;
FnCaStringCtor            g_ca_string_ctor             = nullptr;
FnCaStringDtor            g_ca_string_dtor             = nullptr;

static uintptr_t call_target(uintptr_t call_insn) {
    if (*reinterpret_cast<const uint8_t*>(call_insn) != 0xE8) return 0;
    return call_insn + 5 + *reinterpret_cast<const int32_t*>(call_insn + 1);
}

bool resolve_campaign_command_api() {
    static int s_state = 0;   // 0 not tried, 1 resolved, -1 failed (addresses never change)
    if (s_state != 0) return s_state > 0;
    s_state = -1;
    if (!g_empire_module) {
        Log("[twdll] campaign command registry: game module not set");
        return false;
    }
    MODULEINFO mi = {};
    if (!GetModuleInformation(GetCurrentProcess(), g_empire_module, &mi, sizeof(mi))) {
        Log("[twdll] campaign command registry: GetModuleInformation failed (%lu)", GetLastError());
        return false;
    }
    const uintptr_t base = reinterpret_cast<uintptr_t>(g_empire_module);
    const size_t    size = mi.SizeOfImage;
    const uintptr_t name = Scanner::FindString(base, size, CAMPAIGN_COMMAND_REGISTRATION_ANCHOR);
    const uintptr_t site = name ? Scanner::FindPushRef(base, size, name) : 0;
    if (!site || Scanner::find_signature(site, kRegistrationSiteSize, CAMPAIGN_COMMAND_REGISTRATION_SIG) != site) {
        Log("[twdll] campaign command registry: registration site not found (string 0x%08X, push 0x%08X)", name, site);
        return false;
    }
    const uintptr_t id_ctor  = call_target(site + kCallIdCtor);
    const uintptr_t get      = call_target(site + kCallTableGet);
    const uintptr_t str_ctor = call_target(site + kCallStringCtor);
    const uintptr_t set      = call_target(site + kCallTableSet);
    const uintptr_t str_dtor = call_target(site + kCallStringDtor);
    if (!id_ctor || !get || !str_ctor || !set || !str_dtor) {
        Log("[twdll] campaign command registry: unexpected call layout at 0x%08X", site);
        return false;
    }
    g_command_queue_id_ctor      = reinterpret_cast<FnCommandQueueIdCtor>(id_ctor);
    g_campaign_command_table_get = reinterpret_cast<FnCampaignCommandTableGet>(get);
    g_ca_string_ctor             = reinterpret_cast<FnCaStringCtor>(str_ctor);
    g_campaign_command_table_set = reinterpret_cast<FnCampaignCommandTableSet>(set);
    g_ca_string_dtor             = reinterpret_cast<FnCaStringDtor>(str_dtor);
    Log("[twdll] campaign command registry: site 0x%08X, id 0x%08X, table 0x%08X, set 0x%08X",
        site, id_ctor, get, set);
    s_state = 1;
    return true;
}
