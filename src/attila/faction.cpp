/// @module FACTION_SCRIPT_INTERFACE
/// Extensions to the game's faction object.
#include <windows.h>
#include "../common/tw.h"
#include "game_api.h"
#include "tw_types.h"
#include <string>
#include <vector>

using twdll::TW_Faction;
using twdll::TW_Character;
using twdll::TW_Region;
using twdll::TW_Settlement;
using twdll::TW_CampaignModel;
using twdll::TW_CampaignEnv;
using twdll::TW_GameCore;
using twdll::TW_Databases;
using twdll::TW_CampaignPolitics;
using twdll::TW_CampaignPoliticalParty;
using twdll::TW_PoliticalPartiesMap;
using twdll::TW_PoliticalPartyRecord;
using twdll::TW_CampaignTechnology;

void push_campaign_political_party(lua_State* L, TW_CampaignPoliticalParty* party);
void push_political_party_list(lua_State* L,
                               TW_CampaignPoliticalParty* const* parties,
                               int count);

constexpr size_t FACTION_PTR = twdll::TW_PtrOffset<TW_Faction>::value;

namespace Props {
    static twdll::Property Treasury{&TW_Faction::treasury, FACTION_PTR, "faction"};
}

/***
Memory address of the faction object in hexadecimal format.
@function GetMemoryAddress
@treturn string memory address (e.g. "0x12345678")
@usage local addr = faction:GetMemoryAddress()
*/
static int GetMemoryAddress    (lua_State* L) { return tw_mem_address(L, "faction", FACTION_PTR); }

/***
Amount of gold in the faction's treasury.
@function GetTreasury
@treturn integer current treasury gold amount
@usage
local gold = faction:GetTreasury()
*/
static int GetTreasury      (lua_State* L) { return Props::Treasury.get(L); }

/***
Sets the amount of gold in the faction's treasury.
Persisted natively in savegames and immediately available for building and recruitment.
@function SetTreasury
@tparam integer value new gold amount
@treturn boolean true on success, false otherwise
@usage
-- Give faction 50,000 gold:
faction:SetTreasury(50000)
*/
static int SetTreasury      (lua_State* L) { return Props::Treasury.set(L); }

/***
Makes the specified region the faction's primary capital / home region.

Works even if the faction currently has no home region (e.g. horde settling): properly assigns
the faction's capital, original home region, and home theatre.
@function SetCapital
@tparam REGION_SCRIPT_INTERFACE region the region to become the new capital
@usage
local region = game:model():world():region_manager():region_by_key("att_reg_scandza_hafn")
faction:SetCapital(region)
*/
static int SetCapital(lua_State* L) {
    auto* faction = twdll::tw_unwrap<TW_Faction>(L, 1);
    auto* region  = twdll::tw_unwrap<TW_Region>(L, 2);
    if (!faction || !region) {
        Log("[twdll] SetCapital: null faction or region");
        return 0;
    }
    faction->m_home_region = region;
    if (!faction->m_original_home_region)
        faction->m_original_home_region = region;
    if (!faction->m_home_theatre && region->m_region_data)
        faction->m_home_theatre = region->m_region_data->m_theatre;
    return 0;
}

/***
Returns the faction's flag folder path, as the engine stores it.
@function GetFlagPath
@treturn string flag folder path, e.g. `"data\\ui\\flags\\rom_gondor"`
@usage
local path = faction:GetFlagPath()
*/
static int GetFlagPath(lua_State* L) {
    auto* faction = twdll::tw_unwrap<TW_Faction>(L, 1);
    if (!faction) { l_pushnil(L); return 1; }
    const auto& s = faction->m_flag_and_colours.m_flag_path;
    std::string path = s.m_data ? std::string(s.m_data, s.m_len) : std::string();
    l_pushstring(L, path.c_str());
    return 1;
}

/***
Sets the faction's flag: every flag the game draws for the faction uses the folder at `path`
(`mon_24.png`, `mon_64.png`, `mon_256.png` and the banner textures inside it).

Panels show the new flag the next time they are opened, the HUD faction button (when it is the
local player's faction) at once, and army banners on the campaign map from the next end of turn.
The path is part of the faction's saved state, so it is kept in saves and is not undone when
the Lua state closes. It changes campaign state: in multiplayer call it from a campaign event
that every player runs, never from a UI event. A folder without flag images shows an empty flag.
@function SetFlagPath
@tparam string path flag folder in the engine's form, e.g. `"data\\ui\\flags\\rom_arnor"`
@treturn boolean true if the path was set
@usage
local gondor = cm:model():world():faction_by_key("rom_fact_gondor")
gondor:SetFlagPath("data\\ui\\flags\\rom_arnor")
*/
static int SetFlagPath(lua_State* L) {
    auto* faction = twdll::tw_unwrap<TW_Faction>(L, 1);
    size_t len = 0;
    const char* path = (l_type(L, 2) == LUA_TSTRING) ? l_checklstring(L, 2, &len) : nullptr;
    if (!faction || !path || len == 0 || !g_ca_string_assign) {
        Log("[twdll] faction:SetFlagPath: invalid faction or path");
        l_pushboolean(L, 0);
        return 1;
    }
    g_ca_string_assign(&faction->m_flag_and_colours.m_flag_path, path);
    bool hud = refresh_hud_faction_flag();
    Log("[twdll] faction:SetFlagPath: 0x%08X -> '%s' (HUD button %s)",
        reinterpret_cast<uintptr_t>(faction), path, hud ? "refreshed" : "not captured");
    l_pushboolean(L, 1);
    return 1;
}

/***
Instantly completes research of the given technology for the faction, using the
game's own internal path for finishing a technology.

This triggers all native engine completion mechanics:
- Fires research completion campaign events.
- Grants technology-related campaign achievements.
- Applies unit upgrades and building unlocks immediately.
- Completes parent prerequisites automatically.

Note: this differs from the game's built-in `cm:unlock_technology`, which only
makes a technology selectable in the UI and never actually finishes research.

@warning Calling `InstantlyResearchTechnology` while the in-game Technology Panel
is open will cause a crash due to concurrent UI state invalidation. Always ensure the technology UI panel is closed before invoking this method.
@function InstantlyResearchTechnology
@tparam string technology_key the technology record key from `technologies_tables` (e.g. `"att_tech_military_barracks"`, `"att_hunnic_military_combat_at_distance"`)
@tparam[opt=false] boolean report_to_ui whether to generate UI event feed messages (default: false)
@treturn boolean true if the technology was found and completed, false otherwise
@usage
local ok = faction:InstantlyResearchTechnology("att_hunnic_military_combat_at_distance")
if ok then
    twdll.core.Log("Technology researched instantly!")
end
*/
static int InstantlyResearchTechnology(lua_State* L) {
    if (!g_instant_set_researched || !g_record_index) {
        Log("[twdll] InstantlyResearchTechnology: signatures not resolved");
        return 0;
    }
    if (!g_campaign_model) {
        Log("[twdll] InstantlyResearchTechnology: campaign model not available");
        return 0;
    }

    size_t key_len = 0;
    const char* key = l_checklstring(L, 2, &key_len);
    if (!key) {
        Log("[twdll] InstantlyResearchTechnology: technology key not a string");
        return 0;
    }

    auto* faction = twdll::tw_unwrap<TW_Faction>(L, 1);
    if (!faction) {
        Log("[twdll] InstantlyResearchTechnology: null faction");
        return 0;
    }

    auto* dbs = TW_Databases::get();
    if (!dbs || !dbs->technologies) {
        Log("[twdll] InstantlyResearchTechnology: technologies table not loaded");
        return 0;
    }

    void* record = dbs->technologies->find_record(key, key_len);
    if (!record) {
        Log("[twdll] InstantlyResearchTechnology: no record for key '%s'", key);
        l_pushboolean(L, 0);
        return 1;
    }

    void* manager = faction->m_faction_technology_manager;
    if (!manager) {
        Log("[twdll] InstantlyResearchTechnology: no technology manager");
        l_pushboolean(L, 0);
        return 1;
    }

    Log("[twdll] InstantlyResearchTechnology: faction=0x%08X manager=0x%08X record=0x%08X key='%s'",
        reinterpret_cast<uintptr_t>(faction),
        reinterpret_cast<uintptr_t>(manager),
        reinterpret_cast<uintptr_t>(record), key);

    bool report_to_ui = false;
    if (l_type(L, 3) == LUA_TBOOLEAN) {
        report_to_ui = l_tobool(L, 3);
    }
    g_instant_set_researched(manager, record, report_to_ui);
    l_pushboolean(L, 1);
    return 1;
}

static void update_tech_manager(void* manager) {
    if (g_update_tech_effects) {
        g_update_tech_effects(manager);
    }
}

/***
Gets the current research status of a technology for this faction.

Status enum values:
- `0` = `RESEARCHED` (fully unlocked and active)
- `1` = `RESEARCHED_BUT_DISABLED` (researched, but effect bundle disabled)
- `2` = `BEING_RESEARCHED` (currently selected in faction research queue)
- `3` = `AVAILABLE` (all prerequisites met, eligible to be researched)
- `4` = `UNAVAILABLE` (prerequisites missing / locked in technology tree)
- `5` = `NOT_PRESENT` (technology node not present in faction's tree)
- `6` = `LOCKED_FACTION_LEVEL` (locked by faction imperium / tier level)

@function GetTechnologyStatus
@tparam string technology_key the technology record key from `technologies_tables`
@treturn integer|nil status integer (0=RESEARCHED, 1=RESEARCHED_BUT_DISABLED, 2=BEING_RESEARCHED, 3=AVAILABLE, 4=UNAVAILABLE, 5=NOT_PRESENT, 6=LOCKED_FACTION_LEVEL), or nil if not found
@usage
local status = faction:GetTechnologyStatus("att_hunnic_military_tactical_formations")
*/
static int GetTechnologyStatus(lua_State* L) {
    if (!g_lookup_campaign_tech || !g_record_index) return 0;

    size_t key_len = 0;
    const char* key = l_checklstring(L, 2, &key_len);
    if (!key) return 0;
    auto* faction = twdll::tw_unwrap<TW_Faction>(L, 1);
    if (!faction || !faction->m_faction_technology_manager) return 0;
    auto* dbs = TW_Databases::get();
    if (!dbs || !dbs->technologies) return 0;
    void* record = dbs->technologies->find_record(key, key_len);
    if (!record) return 0;
    TW_CampaignTechnology* tech = g_lookup_campaign_tech(faction->m_faction_technology_manager, record);
    if (!tech) return 0;
    l_pushinteger(L, static_cast<lua_Integer>(tech->m_technology_status));
    return 1;
}

/***
Sets the research status of a technology for this faction and recalculates effects and availabilities.

Status enum values:
- `0` = `RESEARCHED` (instantly unlocks and applies all faction effects)
- `1` = `RESEARCHED_BUT_DISABLED` (marks researched, but disables faction bonuses)
- `2` = `BEING_RESEARCHED` (sets as active research target)
- `3` = `AVAILABLE` (makes available to be clicked and researched)
- `4` = `UNAVAILABLE` (locks / disables from research)
- `5` = `NOT_PRESENT` (marks unassigned)
- `6` = `LOCKED_FACTION_LEVEL` (locks under faction level requirements)

### Engine Save / Load Behavior & Persistence Notice:
The vanilla Total War save format (`.save`) only serializes the list of researched technologies (`RESEARCHED = 0` and `RESEARCHED_BUT_DISABLED = 1`) in its `RESEARCHED_TECHS` block. Intermediate non-researched states (`AVAILABLE = 3`, `UNAVAILABLE = 4`, `BEING_RESEARCHED = 2`, `LOCKED_FACTION_LEVEL = 6`) are never serialized to disk; they are dynamically reconstructed upon campaign load by the engine's database dependency solver (`technologies_nodes_tables`).

Furthermore, during save loading (`post_load_fixup`), the engine's native solver recursively ensures that all parent prerequisites of any researched child technology are automatically marked as researched (`0`).

### Recommendation for Modders:
If your script sets non-standard tree states (e.g. locking specific parent nodes while children are researched, or manually setting nodes to `UNAVAILABLE = 4`), re-apply your `SetTechnologyStatus` calls in a `FirstTickAfterWorldCreated` or `LoadingGame` campaign event callback upon loading a save game.

@function SetTechnologyStatus
@tparam string technology_key the technology record key from `technologies_tables`
@tparam integer status status integer (0=RESEARCHED, 1=RESEARCHED_BUT_DISABLED, 2=BEING_RESEARCHED, 3=AVAILABLE, 4=UNAVAILABLE, 5=NOT_PRESENT, 6=LOCKED_FACTION_LEVEL)
@treturn boolean true on success, false otherwise
@usage
-- Revert a researched technology back to available (unresearched):
faction:SetTechnologyStatus("att_hunnic_military_tactical_formations", 3)

-- Re-apply custom lock on campaign load:
events.FirstTickAfterWorldCreated[#events.FirstTickAfterWorldCreated + 1] = function()
    faction:SetTechnologyStatus("att_hunnic_military_supply_acquisition", 4)
end
*/
static int SetTechnologyStatus(lua_State* L) {
    if (!g_lookup_campaign_tech || !g_record_index) return 0;

    size_t key_len = 0;
    const char* key = l_checklstring(L, 2, &key_len);
    if (!key || l_type(L, 3) != LUA_TNUMBER) return 0;
    auto status = static_cast<uint32_t>(l_tointeger(L, 3));
    auto* faction = twdll::tw_unwrap<TW_Faction>(L, 1);
    if (!faction || !faction->m_faction_technology_manager) return 0;
    auto* dbs = TW_Databases::get();
    if (!dbs || !dbs->technologies) return 0;
    void* record = dbs->technologies->find_record(key, key_len);
    if (!record) return 0;
    void* manager = faction->m_faction_technology_manager;
    TW_CampaignTechnology* tech = g_lookup_campaign_tech(manager, record);
    if (!tech) return 0;
    tech->m_technology_status = status;
    if (status != 0) { // 0 = RESEARCHED
        tech->m_research_points_completed = 0;
    }
    update_tech_manager(manager);
    l_pushboolean(L, 1);
    return 1;
}

/***
Sets a new leader for the faction.

Supports three operational modes:
1. **Silent swap** (`faction:SetFactionLeader(new_char)`): changes the faction leader immediately without firing succession events or modifying political stability.
2. **Standard succession** (`faction:SetFactionLeader(new_char, old_char)`): triggers the standard `faction_succession` (or `faction_succession_regency`) campaign event.
3. **Heir coming of age** (`faction:SetFactionLeader(new_char, old_char, true)`): triggers the `faction_succession_heir_comes_of_age` campaign event.

Automatically resets the new leader's heir status and aligns political party leadership.
@function SetFactionLeader
@tparam CHARACTER_SCRIPT_INTERFACE new_character the character to become the new leader
@tparam[opt] CHARACTER_SCRIPT_INTERFACE old_character the outgoing leader (triggers succession event if provided)
@tparam[opt=false] boolean heir_coming_of_age fire the heir-comes-of-age event variant (default: false)
@usage
-- Mode 1: Silent swap without event popup:
faction:SetFactionLeader(new_general)

-- Mode 2: Standard succession with in-game succession event:
local old_leader = faction:faction_leader()
faction:SetFactionLeader(new_general, old_leader)

-- Mode 3: Heir coming of age succession:
faction:SetFactionLeader(heir_general, old_leader, true)
*/
static int SetFactionLeader(lua_State* L) {
    auto* faction  = twdll::tw_unwrap<TW_Faction>(L, 1);
    auto* new_char = twdll::tw_unwrap<TW_Character>(L, 2);
    auto* old_char = twdll::tw_unwrap<TW_Character>(L, 3);  // may be null
    const bool  heir_coming_of_age = (l_type(L, 4) == LUA_TBOOLEAN) && (l_tointeger(L, 4) != 0);

    if (!faction || !new_char) {
        Log("[twdll] SetFactionLeader: null faction or new_character");
        return 0;
    }
    if (!g_new_faction_leader) {
        Log("[twdll] SetFactionLeader: function not resolved");
        return 0;
    }

    Log("[twdll] SetFactionLeader: faction=0x%08X new=0x%08X old=0x%08X heir=%d",
        faction, new_char,
        old_char, heir_coming_of_age);

    g_new_faction_leader(faction, new_char, old_char, heir_coming_of_age);
    return 0;
}

/***
List interface (@{POLITICAL_PARTY_LIST_SCRIPT_INTERFACE}) for the faction's campaign political parties.
Use `num_items()` and zero-based `item_at(index)` to iterate the parties.
@function GetPoliticalPartyList
@treturn POLITICAL_PARTY_LIST_SCRIPT_INTERFACE list interface for the faction's campaign political parties
@usage
local party_list = faction:GetPoliticalPartyList()
for i = 0, party_list:num_items() - 1 do
    local party = party_list:item_at(i)
    twdll.core.Log(string.format("Party [%s]: Senators=%d, Power=%.1f%%, Primary=%s",
        party:GetKey(), party:GetSenators(), party:GetPower() * 100, tostring(party:IsPrimary())))
end
*/
static int GetPoliticalPartyList(lua_State* L) {
    auto* faction = twdll::tw_unwrap<TW_Faction>(L, 1);
    if (!faction) {
        Log("[twdll] GetPoliticalPartyList: null faction");
        l_pushnil(L);
        return 1;
    }

    const auto& map = faction->m_politics.m_political_parties;
    std::vector<TW_CampaignPoliticalParty*> parties;
    parties.reserve(map.m_count);
    map.for_each([&](TW_CampaignPoliticalParty* party) {
        parties.push_back(party);
    });

    push_political_party_list(L, parties.data(), static_cast<int>(parties.size()));
    return 1;
}

/***
Retrieves the political party in this faction matching the given record key.
@function GetPoliticalParty
@tparam string party_key the party record key from `political_parties_tables` (e.g. `"att_politics_hunni_ruler"`, `"att_politics_hunni_council"`)
@treturn CAMPAIGN_POLITICAL_PARTY_SCRIPT_INTERFACE|nil political party object, or nil if not found
@usage
local party = faction:GetPoliticalParty("att_politics_hunni_ruler")
if party then
    twdll.core.Log("Found party with senators:", party:GetSenators())
end
*/
static int GetPoliticalParty(lua_State* L) {
    auto* faction = twdll::tw_unwrap<TW_Faction>(L, 1);
    const char* key = l_checklstring(L, 2, nullptr);
    if (!faction || !key) {
        Log("[twdll] GetPoliticalParty: null faction or key");
        l_pushnil(L);
        return 1;
    }
    auto* party = faction->m_politics.m_political_parties.find_by_key(key);
    if (!party) {
        l_pushnil(L);
        return 1;
    }
    push_campaign_political_party(L, party);
    return 1;
}

/***
Primary (leading / ruling) political party of the faction.
@function GetPrimaryParty
@treturn CAMPAIGN_POLITICAL_PARTY_SCRIPT_INTERFACE|nil primary political party object, or nil if none
@usage
local ruler_party = faction:GetPrimaryParty()
if ruler_party then
    twdll.core.Log("Ruling party key:", ruler_party:GetKey(), "Senators:", ruler_party:GetSenators())
end
*/
static int GetPrimaryParty(lua_State* L) {
    auto* faction = twdll::tw_unwrap<TW_Faction>(L, 1);
    if (!faction) {
        Log("[twdll] GetPrimaryParty: null faction");
        l_pushnil(L);
        return 1;
    }
    auto* party = faction->m_politics.m_political_parties.find_by_record(faction->m_politics.m_primary_party);
    if (!party) {
        l_pushnil(L);
        return 1;
    }
    push_campaign_political_party(L, party);
    return 1;
}

/***
Checks whether the faction participates in the campaign politics system and has political parties.
@function HasPoliticalParties
@treturn boolean true if the faction has at least one political party, false otherwise
@usage
if faction:HasPoliticalParties() then
    local parties = faction:GetPoliticalPartyList()
    twdll.core.Log("Faction has politics with party count:", parties:num_items())
end
*/
static int HasPoliticalParties(lua_State* L) {
    auto* faction = twdll::tw_unwrap<TW_Faction>(L, 1);
    if (!faction) {
        Log("[twdll] HasPoliticalParties: null faction");
        l_pushboolean(L, 0);
        return 1;
    }
    l_pushboolean(L, faction->m_politics.m_political_parties.m_count > 0);
    return 1;
}

/***
Creates and spawns a new agent character on the campaign map for this faction in the current tick.

Supports two calling styles:
- **Settlement**: `faction:CreateAgent(agent_key, settlement)` — spawns the agent on the campaign map adjacent to the specified settlement.
- **Map coordinates**: `faction:CreateAgent(agent_key, x, y)` — spawns the agent at or adjacent to the specified map coordinates.

@function CreateAgent
@tparam string agent_key database key of the agent (e.g. `"champion"`, `"spy"`, `"dignitary"`, `"priest"`)
@tparam[opt] userdata|number settlement_or_x `SETTLEMENT_SCRIPT_INTERFACE` object or map X coordinate (defaults to faction capital)
@tparam[opt] number y map Y coordinate (required when `settlement_or_x` is an X coordinate)
@treturn boolean true on success, false otherwise
@usage
-- Example 1: Spawn a champion next to a settlement
local capital = faction:home_region():settlement()
faction:CreateAgent("champion", capital)

-- Example 2: Spawn a dignitary at specific map coordinates (x, y)
faction:CreateAgent("dignitary", 516, 381)
*/
static int CreateAgent(lua_State* L) {
    auto* faction = twdll::tw_unwrap<TW_Faction>(L, 1);
    if (!faction) {
        Log("[twdll] faction:CreateAgent: null faction");
        l_pushboolean(L, 0);
        return 1;
    }

    if (l_type(L, 2) != LUA_TSTRING) {
        Log("[twdll] faction:CreateAgent: agent_key must be a string");
        l_pushboolean(L, 0);
        return 1;
    }
    const char* agent_key = l_checkstring(L, 2);

    void* pool_mgr = faction->m_character_recruitment_pool;
    if (!pool_mgr) {
        Log("[twdll] faction:CreateAgent: recruitment pool manager is null");
        l_pushboolean(L, 0);
        return 1;
    }

    auto* dbs = TW_Databases::get();
    if (!dbs || !dbs->agents) {
        Log("[twdll] faction:CreateAgent: agents database table is null");
        l_pushboolean(L, 0);
        return 1;
    }

    void* agent_rec = dbs->agents->find_record(agent_key);
    if (!agent_rec) {
        Log("[twdll] faction:CreateAgent: agent record '%s' not found in database", agent_key);
        l_pushboolean(L, 0);
        return 1;
    }

    void* optional_settlement = nullptr;
    uint32_t logical_pos = 0;
    uint32_t* p_optional_position = nullptr;

    if (l_type(L, 3) == LUA_TNUMBER && l_type(L, 4) == LUA_TNUMBER) {
        uint16_t x = static_cast<uint16_t>(l_tonumber(L, 3));
        uint16_t y = static_cast<uint16_t>(l_tonumber(L, 4));
        logical_pos = (static_cast<uint32_t>(y) << 16) | static_cast<uint32_t>(x);
        p_optional_position = &logical_pos;
    } else if (l_type(L, 3) == LUA_TUSERDATA) {
        optional_settlement = twdll::tw_unwrap<TW_Settlement>(L, 3);
    }

    if (!optional_settlement && !p_optional_position) {
        optional_settlement = faction->m_home_region;
    }

    if (!g_spawn_agent) {
        Log("[twdll] faction:CreateAgent: g_spawn_agent not resolved");
        l_pushboolean(L, 0);
        return 1;
    }

    twdll::TW_CAString empty_id = { 0, 0, "" };

    __try {
        g_spawn_agent(pool_mgr, agent_rec, p_optional_position, optional_settlement, nullptr, &empty_id, 3);
        Log("[twdll] faction:CreateAgent: agent '%s' spawned successfully for faction 0x%08X",
            agent_key, reinterpret_cast<uintptr_t>(faction));
        l_pushboolean(L, 1);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Log("[twdll] faction:CreateAgent: caught SEH exception 0x%08X in engine spawn call", GetExceptionCode());
        l_pushboolean(L, 0);
    }
    return 1;
}

extern const luaL_Reg faction_functions[] = {
    {nullptr, nullptr}
};

static const luaL_Reg faction_methods[] = {
    {"GetMemoryAddress",  GetMemoryAddress},
    {"GetTreasury",       GetTreasury},
    {"SetTreasury",       SetTreasury},
    {"SetFactionLeader",  SetFactionLeader},
    {"SetCapital",        SetCapital},
    {"GetFlagPath",       GetFlagPath},
    {"SetFlagPath",       SetFlagPath},
    {"InstantlyResearchTechnology", InstantlyResearchTechnology},
    {"GetTechnologyStatus", GetTechnologyStatus},
    {"SetTechnologyStatus", SetTechnologyStatus},
    {"GetPoliticalPartyList", GetPoliticalPartyList},
    {"GetPoliticalParty",     GetPoliticalParty},
    {"GetPrimaryParty",       GetPrimaryParty},
    {"HasPoliticalParties",   HasPoliticalParties},
    {"CreateAgent",           CreateAgent},
    {nullptr, nullptr}
};

void register_faction_methods(lua_State* L) {
    l_newmetatable(L, "FACTION_SCRIPT_INTERFACE");
    l_getfield(L, -1, "__index");
    if (l_type(L, -1) == LUA_TTABLE) {
        for (const luaL_Reg* f = faction_methods; f->name; ++f) {
            l_pushstring(L, f->name);
            l_pushcclosure(L, f->func, 0);
            l_settable(L, -3);
        }
        Log("[twdll] FACTION_SCRIPT_INTERFACE extended");
    } else {
        Log("[twdll] WARNING: FACTION_SCRIPT_INTERFACE __index not found");
    }
    l_pop(L, 2);
}
