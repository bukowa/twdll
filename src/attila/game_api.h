#pragma once
#include <cstdint>
#include <windows.h>

extern HMODULE g_empire_module;

using FnNewFactionLeader = void(__thiscall*)(void* faction, void* new_leader, void* old_char, bool heir_coming_of_age);
extern FnNewFactionLeader g_new_faction_leader;

using FnDisbandUnits = void(__cdecl*)(void* units_vector, void* campaign_model);
extern FnDisbandUnits g_disband_units;

// REGION::faction_province_manager(this=REGION*) -> FACTION_PROVINCE_MANAGER*
// Resolved once by initialize_game_api() via FACTION_PROVINCE_MANAGER_SIG.
using FnFactionProvinceManager = void*(__thiscall*)(void* region);
extern FnFactionProvinceManager g_faction_province_manager;

extern void* g_campaign_model;

// CHARACTER_DETAILS::portrait_path
using FnResolvePortraitPath = void*(__thiscall*)(void* details, void* out_str, void* campaign_model);
extern FnResolvePortraitPath g_resolve_portrait_path;

// CA::String::operator=(const char* src)
using FnCaStringAssign = void*(__thiscall*)(void* str, const char* src);
extern FnCaStringAssign g_ca_string_assign;

// ── Campaign command registry (world.SetScriptEventHandler / TriggerCampaignScriptEvent) ──
// Taken from the game's own static registration of a campaign command; resolved once per
// process by resolve_campaign_command_api() (game_sigs.cpp).
namespace twdll { struct TW_CampaignCommandTable; }
// EMPIRECOMMON::COMMAND_QUEUE_ID::COMMAND_QUEUE_ID(const char* name): id = hash of the name
using FnCommandQueueIdCtor = uint32_t*(__thiscall*)(uint32_t* id, const char* name);
extern FnCommandQueueIdCtor g_command_queue_id_ctor;
// EMPIRECAMPAIGN::CAMPAIGN_COMMAND_QUEUE::commands(): the registry (thread-safe static)
using FnCampaignCommandTableGet = twdll::TW_CampaignCommandTable*(__cdecl*)();
extern FnCampaignCommandTableGet g_campaign_command_table_get;
// HashTableNoRemove<card32, COMMAND_QUEUE_ENTRY>::set(key, value): inserts or replaces (copies value)
using FnCampaignCommandTableSet = void(__thiscall*)(twdll::TW_CampaignCommandTable* table, const uint32_t* key, const void* value);
extern FnCampaignCommandTableSet g_campaign_command_table_set;
// CA::String::String(const char*) and CA::String::~String()
using FnCaStringCtor = void*(__thiscall*)(void* str, const char* src);
extern FnCaStringCtor g_ca_string_ctor;
using FnCaStringDtor = void(__thiscall*)(void* str);
extern FnCaStringDtor g_ca_string_dtor;
bool resolve_campaign_command_api();

// CA::UniString::operator=(const wchar_t* src)
using FnCaUniStringAssign = void*(__thiscall*)(void* unistr, const wchar_t* src);
extern FnCaUniStringAssign g_ca_unistring_assign;

// CHARACTER_DETAILS_ART_SET_INFO::update_art_set
using FnUpdateArtSet = int(__thiscall*)(void* art_info, void* details, void* campaign_model);
extern FnUpdateArtSet g_update_art_set;

// ── Technology research ─────────────────────────────────────────────────────
using FnInstantSetResearched = void(__thiscall*)(void* manager, void* record, bool report_to_ui);
extern FnInstantSetResearched g_instant_set_researched;

namespace twdll { struct TW_CampaignTechnology; }

using FnLookupCampaignTech = twdll::TW_CampaignTechnology*(__thiscall*)(void* manager, void* record);
extern FnLookupCampaignTech g_lookup_campaign_tech;

using FnUpdateTechEffects = void(__thiscall*)(void* manager);
extern FnUpdateTechEffects g_update_tech_effects;

// DATABASE_TABLE::record_index
using FnRecordIndex = void*(__thiscall*)(void* table, void* key_string);
extern FnRecordIndex g_record_index;

// UNIT::convert_unit
using FnConvertUnit = void*(__cdecl*)(void* old_unit, void* force, void* target_record);
extern FnConvertUnit g_convert_unit;

namespace twdll { struct TW_CAString; struct TW_CAUniString; struct TW_CampaignEnv; }

// CAMPAIGN_ENV::save_game
using FnSaveGame = bool(__thiscall*)(twdll::TW_CampaignEnv* env, const twdll::TW_CAUniString* name, void* startpos_info, char save_to_cloud, char save_to_cloud_and_disk);
extern FnSaveGame g_save_game;

// CAMPAIGN_ENV::load_game
using FnLoadGame = int(__thiscall*)(twdll::TW_CampaignEnv* env, const twdll::TW_CAUniString* path, char load_from_cloud);
extern FnLoadGame g_load_game;

// CHARACTER::add_trait
using FnAddTrait = int(__thiscall*)(void* ch, const twdll::TW_CAString* trait_str, int points, int show_msg);
extern FnAddTrait g_add_trait;

// CHARACTER_TRAITS::set_effect_list
using FnSetEffectList = void(__thiscall*)(void* traits);
extern FnSetEffectList g_set_effect_list;

// CHARACTER::get_loyalty
using FnGetLoyalty = int(__thiscall*)(void* ch);
extern FnGetLoyalty g_get_loyalty;

// CHARACTER::get_loyalty_factors
using FnGetLoyaltyFactors = void*(__thiscall*)(void* ch, void* factors_buf);
extern FnGetLoyaltyFactors g_get_loyalty_factors;

// FACTION::get_faction_record
using FnGetFactionRecord = void*(__thiscall*)(void* faction);
extern FnGetFactionRecord g_get_faction_record;

// CHARACTER::reassign_faction
using FnReassignFaction = void(__thiscall*)(void* ch, void* target_fac, void* fac_rec, void* rebel_region, int replenish, int bribed, int kill_faction_if_leader);
extern FnReassignFaction g_reassign_faction;

// CHARACTER_RECRUITMENT_POOL::spawn_agent
using FnSpawnAgent = void(__thiscall*)(
    void* recruitment_pool_mgr,
    void* agent_record,
    uint32_t* optional_position,
    void* optional_settlement,
    void* optional_military_force,
    void* script_id_ca_string,
    unsigned int character_type
);
extern FnSpawnAgent g_spawn_agent;

// Address of the `mov eax, [eax+0x13C]` instruction in the REINFORCEMENTS_MANAGER
// ctor, resolved by initialize_game_api().
extern uintptr_t g_reinf_cap_insn_addr;

// EMPIREBATTLE::MANAGER ctor/dtor entry points, resolved by initialize_game_api().
extern uintptr_t g_battle_ctor_addr;
extern uintptr_t g_battle_dtor_addr;

// CHARACTER_RECRUITMENT_POOL_MANAGER::recruit_character_entry_impl (sub_107E6C80)
using FnRecruitCharacterEntryImpl = void*(__thiscall*)(
    void* pool_mgr,                        // ecx (this)
    void* item,                            // arg_0
    void* region,                          // arg_4
    void* supplied_force,                  // arg_8
    void* pos,                             // arg_C (LOGICAL_POSITION)
    void* agent_record_type,               // arg_10 (AGENT_RECORD*)
    unsigned int new_legacy_def,           // arg_14
    void* legacy_to_reinstate,             // arg_18
    void* generals_unit,                   // arg_1C
    void* generals_unit_bodyguard_details, // arg_20
    char suppress_ui_messages,             // arg_24
    void* ignore_agent_cap                 // arg_28
);
extern FnRecruitCharacterEntryImpl g_recruit_character_entry_impl;

// CHARACTER::get_map_piece (sub_107DCAB0)
using FnGetCharacterMapPiece = void*(__thiscall*)(void* character);
extern FnGetCharacterMapPiece g_get_character_map_piece;

// CHARACTER::kill_instant_and_commanded_unit
using FnKillInstantAndCommandedUnit = int(__thiscall*)(void* character, int death_type);
extern FnKillInstantAndCommandedUnit g_kill_instant_and_commanded_unit;

// CampaignSettlementCallback::Initialize entry point, resolved by initialize_game_api().
extern uintptr_t g_settlement_cb_initialize_addr;

// CAI make_occupation_decision entry point, resolved by initialize_game_api().
extern uintptr_t g_make_occupation_decision_addr;

// UIDLL::BattleLandUnitCardStyle::update_information_changed entry point
extern uintptr_t g_update_card_info_addr;

// EMPIREBATTLE::UNIT::attack_behaviour_states_update and ::is_behaviour_allowed entry points
// (battle.EnableGuardModeToggle)
extern uintptr_t g_unit_behaviour_states_update_addr;
extern uintptr_t g_unit_is_behaviour_allowed_addr;

// EMPIREBATTLE::SQUAD_TASK_ATTACK_UNIT_MELEE::should_pursue_enemy and
// SQUAD_TASK_ATTACK_UNIT_MISSILE::should_intercept_target (battle.EnableGuardModeToggle)
extern uintptr_t g_squad_melee_should_pursue_addr;
extern uintptr_t g_squad_missile_should_intercept_addr;
// SQUAD_TASK_ATTACK_UNIT_MISSILE::FIRE_STATE::eval_edges (battle.EnableGuardModeToggle)
extern uintptr_t g_squad_missile_fire_eval_addr;
extern uintptr_t g_squad_missile_wait_eval_addr;
extern uintptr_t g_squad_missile_perform_eval_addr;

// UIDLL::BattleHealthBar value setter (current, max)
extern uintptr_t g_battle_health_bar_set_values_addr;

// UIDLL::BattleHealthBar::OnUpdatePulse entry point
extern uintptr_t g_battle_health_bar_on_update_pulse_addr;

// EMPIREBATTLE::UNIT::calculate_engine_hit_points entry point
extern uintptr_t g_unit_calc_engine_hit_points_addr;

// BUILDING_PIECE::kill_all_entities_within_killzone: outline index pick and wall radius compare
extern uintptr_t g_killzone_outline_index_addr;
extern uintptr_t g_killzone_wall_radius_addr;
// BUILDING_PIECE::set_destruction_level: the call of kill_all_entities_within_killzone (+0xC)
extern uintptr_t g_killzone_call_addr;
// EMPIREBATTLE::BUILDING setup, after the world matrix is set (building_scale.cpp)
extern uintptr_t g_building_world_matrix_set_addr;
extern uintptr_t g_building_lite_world_matrix_set_addr;
// SHADOW_MAP_VIEW::update_shadow_near_far_distances entry point (shadow_splits.cpp)
extern uintptr_t g_shadow_near_far_update_addr;
// The shadow rasterizers' bias setter, fn 0x117846d0 (shadow_depth_clamp.cpp)
extern uintptr_t g_shadow_rasterizer_bias_addr;
// Advice component callback that builds the character's encyclopedia address, and the unguarded
// region -> province location read of the campaign character info panel (campaign_ui_null_fixes.cpp)
extern uintptr_t g_advice_character_page_addr;
extern uintptr_t g_char_panel_region_name_addr;
// Faction loader: the reader-values call before the legacy pools, and the faction key read; legacy
// loader: the call of the skill loader (legacy_traditions_load_fix.cpp)
extern uintptr_t g_faction_load_legacy_pools_addr;
extern uintptr_t g_faction_load_key_read_addr;
extern uintptr_t g_legacy_load_skills_addr;
// Imposter generator: where the sprite's box has been chosen, and the sprite camera's depth range (imposter_boxes.cpp)
extern uintptr_t g_imposter_box_chosen_addr;
extern uintptr_t g_imposter_depth_range_addr;
// Sprite draw: where a sprite's ground height is loaded; ENTITY_TRACKER: where a unit's sprite animation is chosen
extern uintptr_t g_imposter_draw_ground_addr;
extern uintptr_t g_imposter_animation_type_addr;
extern uintptr_t g_campaign_key_content_tail_addr;
extern uintptr_t g_gift_region_availability_addr;
extern uintptr_t g_gift_region_list_filter_addr;
extern uintptr_t g_custom_battle_default_map_addr;
// Game heap: allocate N MERCENARY_POOL_UNIT (0x2C each) / free any CA heap block
using FnMercAllocUnits = void*(__cdecl*)(int count);
using FnCaFree = void(__cdecl*)(void* p);
extern FnMercAllocUnits g_merc_alloc_units;
extern FnCaFree g_ca_free;
// Diplomacy region trade, garrison change-hands and CHARACTER::kill_instant (governor protection)
extern uintptr_t g_region_trade_apply_addr;
extern uintptr_t g_settlement_pre_change_hands_addr;
extern uintptr_t g_character_kill_instant_addr;
// CAI recruitment location search: province -> region step (world.EnableAiRecruitInArmyRegion)
extern uintptr_t g_ai_recruit_region_pick_addr;
// Settlement battle tile groups: owner-subculture call site, and the settlement owner lookup whose
// primary-slot call the hook reuses (world.EnableSettlementTileByBuildingCulture)
extern uintptr_t g_settlement_tile_subculture_addr;
extern uintptr_t g_settlement_owner_addr;
// UNIT::can_disband, CCQ_DISBAND_UNIT handler and the units panel check (world.AllowDisbandImmortalCharacters)
extern uintptr_t g_unit_can_disband_addr;
extern uintptr_t g_ccq_disband_unit_addr;
extern uintptr_t g_units_panel_can_disband_addr;
// Skill card level pips: first of the two pip-setter calls (world.EnableThirdSkillLevelPip)
extern uintptr_t g_skill_pip_site_addr;
// UIDLL::HudClanButton (campaign HUD faction button): Initialise entry point and the
// faction-flag image setter it calls (thiscall, callback in ecx, no arguments).
extern uintptr_t g_hud_clan_button_init_addr;
using FnHudFactionFlagSetImage = void(__thiscall*)(void* hud_clan_button);
extern FnHudFactionFlagSetImage g_hud_faction_flag_set_image;
// Re-applies the local faction's flag to every live HUD faction button (campaign_ui.cpp).
// Returns how many buttons were refreshed.
int refresh_hud_faction_flag();

int* get_max_units_in_army();
int* get_max_units_in_navy();

namespace twdll {
    struct TW_TweakerMap;
    struct TW_ITweaker;
}
extern twdll::TW_TweakerMap* g_tweaker_map;
twdll::TW_ITweaker* find_engine_tweaker(const char* name, size_t len);

void refresh_settlements_display();
