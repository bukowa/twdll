# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added
- Added `twdll.battle.EnableMountAttackSprites([enabled=true])` — far away, elephants and similar mounts no longer disappear while they play their own attack animations (`MOUNT_ATTACK_*`); they are shown standing, as other attacking units are. Display only, safe in multiplayer. Returns `true`/`false`, or `nil` if the code is not found in the game build. Removed on Lua teardown. API version 24.
- Added `twdll.battle.SetImposterBox(skeleton, half_size, [bottom=-0.1], top)` — sets the size of the far-distance sprites of every unit, mount or creature on a skeleton. The game uses one fixed size each for men, mounts and elephants, so sprites of custom skeletons could float above the ground, and those of very large creatures showed pieces of other sprites. `SetImposterBox(skeleton, nil)` removes the box. The box should reach a little below the lowest point of the animations; since API version 24 that no longer lifts the sprite. Call it when `battle_scripted.lua` loads. Display only, safe in multiplayer. API version 23.
- Added `twdll.tweakers.EnableLegacyTraditionsLoadFix([enabled=true])` — fixes destroyed armies and navies losing traditions when a save is loaded: the game dropped the traditions of a waiting legacy that only some factions have (for example the eastern desert factions' Self-Sufficiency), so an army reinstated after a load came back without them. Nothing else that is loaded changes. Must be on while the save loads; in multiplayer every player must enable it. Returns `true`/`false`, or `nil` if the code is not found in the game build. Removed on Lua teardown. API version 22.
- Added `twdll.tweakers.EnableRecruitCardEncyclopediaFix([enabled=true])` — fixes the game crashing when a card of the campaign's agent recruitment list (for example "Recruit Agent - Priest") is right-clicked to open its encyclopedia page. A card has no character yet, so the right-click now opens nothing; every other encyclopedia right-click is unchanged. Display only, safe in multiplayer. Returns `true`/`false`, or `nil` if the code is not found in the game build. Removed on Lua teardown. API version 21.
- Added `twdll.tweakers.EnableRegionlessCharacterPanelFix([enabled=true])` — fixes the game crashing when the pointer hovers over a general standing in a region without a settlement. Such a character shows an empty location text in the character panel and tooltip; every other character is unchanged. Display only, safe in multiplayer. Returns `true`/`false`, or `nil` if the code is not found in the game build. Removed on Lua teardown. API version 21.
- Added `twdll.world.EnableSettlementTileByBuildingCulture([enabled=true])` — a settlement's battle map follows the culture of its main building instead of its owner's. The game picks settlement tiles (and so the walls on the map) from the owner's subculture and culture, while the battle's wall height and siege equipment come from the main building, which keeps its culture when the settlement is captured; where two cultures wall their settlements differently, a captured settlement fought on walls that did not match its building. While enabled, a settlement whose main building is not one of the owner's culture variants (`building_culture_variants`) uses the building's subculture for its tiles; buildings that list the owner keep the owner's tiles. A row that names only a culture uses that culture's first subculture. In multiplayer every player must enable it. Returns `true`/`false`, or `nil` if the code is not found in the game build. Removed on Lua teardown. API version 20.
- Added `twdll.world.TriggerCampaignScriptEvent(faction_cqi, trigger)` and `twdll.world.SetScriptEventHandler(handler)` — campaign script events that are safe in multiplayer, like Warhammer 3's `CampaignUI.TriggerCampaignScriptEvent` and `UITriggerScriptEvent`. `TriggerCampaignScriptEvent` queues the event like a player's order (for example from a UI event, which runs only on the clicking machine); the handler then runs with `(faction_cqi, trigger)` on every machine in the same game tick, so it may change the game without a desync. The trigger is a string of at most 1024 bytes. `SetScriptEventHandler(nil)` turns events off. In multiplayer every player must set a handler. `TriggerCampaignScriptEvent` returns `true` if queued, `false` if not; both return `nil` if the code is not found in the game build. Campaign only; removed on Lua teardown. API version 19.
- Added `twdll.world.AllowDisbandImmortalCharacters([enabled=true])` — lets the player disband the units of immortal characters, which the game greys out. The character is then wounded (convalescing) instead of removed, as when he falls in battle; the game's other disband rules still apply, and AI factions and automatic disbands are unchanged. The disband order runs on every machine, so in multiplayer every player must have it on. Returns `true`/`false`, or `nil` if the code is not found in the game build. Removed on Lua teardown. API version 18.
- Added `twdll.tweakers.EnableShadowDepthClamp([enabled=true])` — fixes the sun's shadows of tall casters (a mountain over a valley, a high cliff) ending in a straight line, on the campaign map and in battle. Each shadow cascade only reaches 150 units sunward of the ground it shades and the game clipped taller casters out of it; the shadow rasterizers now clamp depth instead of clipping it, so such casters still cast. Applies to the shadow rasterizers the game creates while it is on (call it before a battle or map loads). Display only, safe in multiplayer. Returns `true`/`false`, or `nil` if the code is not found in the game build. Removed on Lua teardown; rasterizers already created keep the fix.
- Added `twdll.tweakers.EnableShadowSplitFix([enabled=true])` — fixes the sun's shadows flickering and "retreating" at low frame rates, on the campaign map and in battle. The game fits its shadow cascades to a depth range measured a few frames earlier and keeps it once the camera stops, so after a quick zoom the near shadows broke up and stayed wrong until the camera moved again; with the fix the range follows the camera while it moves and is measured again at the camera it stops at. A still camera keeps the game's own behaviour. Display only, safe in multiplayer. Returns `true`/`false`, or `nil` if the code is not found in the game build. Removed on Lua teardown.
- Added `twdll.battle.EnableBuildingScale([enabled=true])` — battle map buildings take the scale stored with them in the map (x, y and z along the building's own axes, each positive: the game draws a mirrored building inside out), which the game reads but ignores; collision, camera collision and unit paths follow the scaled shape. Lite buildings outside the playable area are scaled too; far buildings (the tile's outfield list) have no scale. Changes the battle simulation, so every multiplayer player must use the same setting. Call it from `battle_scripted.lua` before the battle loads. Returns `true`/`false`, or `nil` if the code is not found in the game build. Restored on Lua teardown.
- Added `twdll.world.EnableThirdSkillLevelPip([enabled=true])` — the skill tree card sets its level pips with two hard-coded calls (levels 1 and 2); while this is on, the second call also sets pip 3, so a UI layout with a `level3` component on the skill card shows a third level (display only; without the component nothing happens). Returns `true`/`false`, or `nil` if the code is not found in the game build. Removed on Lua teardown.
- Extended the game's faction interface (`FACTION_SCRIPT_INTERFACE`) with `GetFlagPath()` and `SetFlagPath(path)` — read or change the folder the faction's flag is drawn from (e.g. `"data\ui\flags\rom_arnor"`). Panels show the new flag when they are next opened, the local player's HUD faction button at once, and army banners on the campaign map from the next end of turn. The flag is kept in saves; it changes campaign state, so in multiplayer call it from a campaign event every player runs. `SetFlagPath` returns `true`/`false`.
- Added `twdll.world.EnableAiRecruitInArmyRegion([enabled=true])` — fixes AI armies that never recruit while standing in a region of the province the AI chose to recruit them in, other than that province's first region (usually the capital): such an army now recruits where it stands when its faction owns that region. Units and recruitment capacity are province-wide, so it gets the same units. Armies outside the chosen province and human factions are unchanged. Returns `true`/`false`, or `nil` if the code is not found in the game build. Removed on Lua teardown; in multiplayer every player must enable it.
- Added `twdll.battle.EnableGuardModeToggle([enabled=true], [default_on=true])` — shows the "Toggle Guard Mode" button (unit behaviour `defend`) in battles. Attila has Thrones of Britannia's guard mode but clears its allowed bit for every unit (so the ability panel never builds the button) and forces it on at every behaviour-state update. While enabled the button is built for any selection without a ship group and the player's choice is kept; `default_on=false` starts new units with guard off as Thrones of Britannia does. While enabled, a guarded unit does not pursue enemies that rout (as in Thrones of Britannia), and a guarded missile unit behaves as in Medieval II: it never moves to get a shot and never fires on at a target out of range or out of sight. With fire at will off it keeps the target, waits in place and fires again when the target is back in reach (an order on a target out of range is kept the same way); with fire at will on it keeps an out-of-range order until it has fired on it, then drops the target when it goes out of reach and picks one in range. Changes the battle simulation, so every multiplayer player must use the same setting. Returns `true`/`false`, or `nil` if the code is not found in the game build. Removed on Lua teardown. API version 16.
- Added `twdll.battle.EnableToBCollapseKillZone([enabled=true])` — applies Thrones of Britannia's version of the kill zone around a destroyed wall or tower piece: a fort tower that collapses (when its capture point is taken or under artillery) kills nobody; around wall pieces, men on a fort wall farther than 7 m (Attila: 10 m) only stumble, and the kill area is the outline of the piece as it stood (destruction level index - 1, clamped at 0) instead of the level it falls to. Changes the battle simulation, so every multiplayer player must use the same setting. Returns `true`/`false`, or `nil` if the code is not found in the game build. Restored on Lua teardown.
- Added `twdll.battle.EnableUnitCardHitPoints([enabled=true])` — the health bar on battle unit cards shows the unit's remaining hit points (living men's hit points over full-strength hit points, plus artillery pieces) instead of the share of men alive; the men number on the card is unchanged. The health bar on the unit's flag shows the same value as the card. Display only, safe in multiplayer; follows the game's own threading check for reading units from the UI. Returns `true`/`false`, or `nil` if the code is not found in the game build. Removed on Lua teardown.
- Added `twdll.world.ProtectGovernorsOnRegionTrade([enabled=true])` — when a region changes hands through an accepted diplomacy deal (the vanilla "Gift Region" option, or regions offered or demanded in any deal), the governor living in its settlement is no longer killed: the game records him as convalescing (wounded) instead, and his own immortality setting is kept as it was. Captures, sacks, occupation decisions and `cm:transfer_region_to_faction` are unchanged. Returns `true`/`false`, or `nil` if the code is not found in the game build. Removed on Lua teardown; in multiplayer every player must enable it.
- Extended the game's military force interface (`MILITARY_FORCE_SCRIPT_INTERFACE`) with `AppointCharacter(character, [options])` — assigns a character as the commanding general of the army, creating their bodyguard unit (supports `{ bodyguard_key = string }`) and returning the previous general to the faction court.
- Extended the game's region and faction interfaces (`REGION_SCRIPT_INTERFACE`, `FACTION_SCRIPT_INTERFACE`) with `GetMercenaryPool()`, `AddMercenaryUnits(unit_key, count, [options])`, `RemoveMercenaryUnits(unit_key, count)`, `SetMercenaryUnitCap(unit_key, cap)` and `SetMercenaryUnitReplenishment(unit_key, chance, max_per_turn)` — read and change the province mercenary pool (region) or the faction-unique mercenary pool (faction). `AddMercenaryUnits` adds a new pool entry when the unit is not in the pool (`options` `{ cap, replenish_chance, max_replenish }`), otherwise raises the count up to the current cap; `SetMercenaryUnitCap` sets the base cap that the engine multiplies by the pool cap modifiers at turn start. Changes are saved with the game. In multiplayer, call them from campaign model events that fire on every machine, not from UI events.
- Added `twdll.world.SetCustomBattleDefaultMap([mapname])` — sets which campaign map the custom battle screen selects when it opens (the game hard-codes the `campaign_map_playable_areas` row with mapname `"main_attila_map"`). Pass a `mapname` (max 63 characters) or nil to restore the vanilla default; returns the mapname now selected, or `nil` if the code is not found in the game build. Custom mapnames also need `AllowCustomCampaignKeys()`. Stays in effect until changed or the game exits (the custom battle screen is rebuilt after a battle while no Lua state is loaded; a teardown restore reset its minimap to the vanilla map).
- Added `twdll.world.AllowGiftRegion([enabled=true], [options])` and `twdll.world.GetGiftRegionState()` — offer the vanilla "Gift Region" diplomacy option between any factions instead of only to hordes. By default it opens the option for the proposing faction; `options` `{ reverse = bool, horde_givers = bool }` also open it for the other side of the negotiation and let hordes give regions. Faction capitals still cannot be gifted. Rolled back on Lua teardown like other world patches; returns `true`/`false`, or `nil` if the code is not found in the game build. `GetGiftRegionState()` returns `{ any, reverse, horde_givers }`.
- Added `twdll.world.AllowCustomCampaignKeys([enabled=true])` and `twdll.world.IsCustomCampaignKeysAllowed()` — make campaigns with custom keys count as base-game content instead of unowned DLC (no "locked DLC" dialog, listed in multiplayer, accepted when joining a multiplayer campaign); vanilla and DLC campaigns keep their flags. Call from the frontend script; unlike other patches it stays in effect until disabled or the game exits, because the ownership checks run across Lua state changes. Returns `true`/`false`, or `nil` if the check is not found in the game build.
- Added `twdll.core.GetApiVersion()`, `twdll.core.GetNamespace()` and `twdll.core.GetModulePath()` — return the DLL's Lua API version (currently `17`), the namespace it was built with and the full path of the loaded DLL file.
- Added `twdll.core.CleanupOldFiles()` (namespaced builds only) — deletes older `<namespace>_*.dll` files left next to the running DLL and returns an array of the deleted file names, or `nil` plus a reason.
- Added the `TWDLL_NAMESPACE` build option — mods that bundle their own build can rename the global tables (`<ns>`, `<ns>_character`, ...), the Lua registry key and the log file (`<ns>.log`) so they cannot collide with another mod's twdll.
- Added `twdll.battle.EnableSmeHealthBars([enabled=true])` — updates health bars on unit cards and 3D banners in real time for 1-man units (SMEs, monsters, single heroes) based on remaining hit points.

### Changed
- Engine hooks and tweakers now stay active while any Lua state that loaded twdll is alive (frontend, campaign or battle) and are rolled back when the last one closes; previously closing the first state that loaded the DLL removed them for every other state. The DLL also pins itself in memory so it is never unloaded while hooks point into it.
- Faster start-up: game function addresses are resolved once per game process instead of on every hook re-install (new campaign, post-battle reload), and the signature, string and `push` reference scans skip ahead to candidate bytes instead of testing every offset (about 0.9 s down to about 0.3 s for the first load on Attila).
- `luaopen_twdll` now returns `nil` plus a reason instead of installing a second set of hooks when another twdll module is already active in the game process.

### Fixed
- Fixed `twdll.tweakers.SetInt(name, val)` returning `true` when setting non-existent tweaker names, properly returning `false` on unresolved names matching `SetFloat` and `SetBool`.

## [0.10.0] - 2026-08-23

### Added
- Added `twdll.tweakers` module and `TWEAKER_SCRIPT_INTERFACE` object interface (`twdll.tweakers.<name>.value = val`, `twdll.tweakers.Find(name)`, `twdll.tweakers.GetList()`, `twdll.tweakers.Dump()`) — provides dynamic reflection, inspection, and modification of all 3,731 internal developer engine tweakers across campaign variables, battle combat, AI behaviors, and rendering with automatic state rollback on Lua teardown. Transparently routes mutations to the active campaign model for all 714 Campaign Variables (action points, marriage/child birth rates, cultural conversion, looting, attrition, autoresolve, and plagues) alongside direct KV database items and per-frame shader/physics tweakers. Supports direct table property assignment (`twdll.tweakers.<name>.value = val`), property inspection on tweaker objects (`.name`, `.category`, `.description`, `.file`, `.line`, `.value`), object method chaining (`:GetValue()`, `:SetValue(val)`), and bulk list iteration via `GetList()`.
- Extended the game's faction interface (`FACTION_SCRIPT_INTERFACE`) with `GetTechnologyStatus(technology_key)` and `SetTechnologyStatus(technology_key, status)` — reads and dynamically changes technology research statuses (`0` = researched, `1` = disabled, `2` = researching, `3` = available, `4` = unavailable, `5` = not present, `6` = locked by faction level), instantly recalculating faction effect lists in real time (custom non-researched statuses must be re-applied on `FirstTickAfterWorldCreated` after save/load due to vanilla tree solver re-evaluations).
- Extended the game's faction interface (`FACTION_SCRIPT_INTERFACE`) with `InstantlyResearchTechnology(technology_key, [report_to_ui=false])` — instantly completes research of a technology through the game's native research completion path, firing events, achievements and unit upgrades and completing parent prerequisites recursively (defaults `report_to_ui` to false to prevent engine crashes on technology modules without completion bundles).
- Added `twdll.world.SaveGame(filename)`, `twdll.world.LoadGame(filename)`, `twdll.world.ExitToMainMenu()`, and `twdll.world.ExitGame()` — provides full programmatic control over the campaign lifecycle, enabling saving the active game to disk, loading saved games, exiting campaign to the main menu, and cleanly exiting the game process to Windows.
- Added `twdll.core.GetBuildSha()` — returns the 40-character hexadecimal git commit SHA hash from which the active DLL binary was compiled.
- Extended the game's character interface (`CHARACTER_SCRIPT_INTERFACE`) with `GetFullName()`, `GetForename()`, `SetForename(name)`, `GetForenameKey()`, `SetForenameKey(key)`, `GetFamilyName()`, `SetFamilyName(name)`, `GetFamilyNameKey()`, `SetFamilyNameKey(key)`, `GetClanName()`, `SetClanName(name)`, `GetClanNameKey()`, `SetClanNameKey(key)`, `GetOtherName()`, `SetOtherName(name)`, `GetOtherNameKey()`, and `SetOtherNameKey(key)` — dynamically reads and modifies all 4 name slots (forename, clan name, family name, and other name/title) on any character, providing explicit dual-path support for direct in-memory custom UTF-8 text strings as well as multi-language database localisation keys (`names.loc`), persisted across turns and save/load.
- Extended the game's character interface (`CHARACTER_SCRIPT_INTERFACE`) with `IsImmortal()`, `SetImmortal(is_immortal)`, `GetResurrectionTurns()`, and `SetResurrectionTurns(turns)` — inspects and controls character immortality flags (wounding instead of permanent death) and resurrection countdown turns.
- Extended the game's faction interface (`FACTION_SCRIPT_INTERFACE`) with `CreateAgent(agent_key, [settlement_or_x], [y])` — instantly creates and spawns a new agent character (e.g. `"spy"`, `"champion"`, `"dignitary"`, `"priest"`) on the campaign map adjacent to a settlement (defaults to faction capital) or at specific map coordinates (x, y) in the current tick.
- Extended the game's character interface (`CHARACTER_SCRIPT_INTERFACE`) with `TransferToFaction(target_faction, [options])` — instantly transfers the character and their commanded military force to another faction in the current tick. Supports an optional table `{ replenish_units = bool, rebel_region = region }`, with native engine cleanup of governorships/commerce raids/political plots, instant unit replenishment, regional rebel army creation, and proper event emission.
- Extended the game's character interface (`CHARACTER_SCRIPT_INTERFACE`) with `GetLoyalty()`, `GetLoyaltyModifier()`, `SetLoyaltyModifier(value)`, and `GetLoyaltyFactorList()` — dynamically reads total calculated character loyalty (0 to 10), inspects and adjusts the direct character loyalty modifier, and returns a detailed key-value table breakdown of all active loyalty factors resolved directly from the game's `loyalty_factors_tables` database.
- Extended the game's character interface (`CHARACTER_SCRIPT_INTERFACE`) with `AddTrait(trait_key, [show_message])`, `RemoveTrait(trait_key)`, and `GetTraitList()` — dynamically adds traits (via native command queue), removes traits and cleanly recalculates active stat bonuses and effect bundles, and returns a Lua array of all trait key strings currently present on the character.
- Added `twdll.world.GetMaxTraits()` and `twdll.world.SetMaxTraits(val)` — dynamically gets or sets the maximum character trait cap (vanilla hardcap of 10), enabling characters to acquire and display more traits across all trait acquisition systems.
- Extended the game's military force interface (`MILITARY_FORCE_SCRIPT_INTERFACE`) with `GetIntegrity()`, `SetIntegrity(value)`, and `HasIntegrity()` — dynamically gets, sets (with clamping between 0.0 and 100.0), or checks army integrity in real time.
- Extended the game's unit interface (`UNIT_SCRIPT_INTERFACE`) with `Disband()` — disbands (permanently removes) this unit from its military force using the engine's native disband path.
- Extended the game's military force interface (`MILITARY_FORCE_SCRIPT_INTERFACE`) with `DisbandUnits(...)` — disbands one or more units from the military force, accepting either `UNIT_SCRIPT_INTERFACE` objects or integer unit indices (0-indexed) as varargs.
- Extended the game's character interface (`CHARACTER_SCRIPT_INTERFACE`) with `SetArtSet(art_set_key)` — dynamically changes the character's visual master bundle (Campaign VMD, Battle VMD, Politician VMD, and 2D portraits) in real time, persisted across turns and save/load.
- Extended the game's character interface (`CHARACTER_SCRIPT_INTERFACE`) with `GetArtSet()` returning an `ARTSET_SCRIPT_INTERFACE` userdata for character art sets and portrait data (`GetKey`, `GetCulture`, `GetSubculture`, `GetFaction`, `GetAgent`, `GetGroup`, `IsCustom`, `IsMale`, `HasAging`, `HasSeasonal`, `HasLevelling`, `HasHealth`, `HasReligion`, `IsFactionLeaderSet`, `GetPortraitPath`, `GetSettingsId`).
- Added `twdll.cai.EnableLogging([enabled])` — enables or disables real-time Campaign AI decision logging and telemetry to `twdll.log`, capturing settlement occupation choices (`OCCUPY`, `SACK`, `RAZE`, `LOOT`, etc.) and decision bitmasks.
- Added `REGION_SCRIPT_INTERFACE:GetReligionList()` returning a `RELIGION_LIST_SCRIPT_INTERFACE` list of all religions present in the region, and `REGION_SCRIPT_INTERFACE:GetReligionProportion(religion_key)` returning the raw float proportion (0.0 to 1.0) of a specific religion. Added `RELIGION_SCRIPT_INTERFACE` (`GetKey`, `GetProportion`, `GetIconPath`) representing individual religion entries.
- Added `twdll.campaign_ui.SetEncyclopediaUrl(url)` and `twdll.campaign_ui.GetEncyclopediaUrl()` — dynamically gets or sets the base URL prefix for the in-game encyclopedia (e.g. redirecting in-game encyclopedia buttons to a custom local or web server), with automatic restoration of the game's default URL when passed `nil` or an empty string.
- Extended the game's settlement slot interface (`SLOT_SCRIPT_INTERFACE`) with `GetBuildingRotation()`, `SetBuildingRotation(rotation)`, and `Refresh()` — reads or sets the campaign-map building model rotation (`0..5`, representing 60-degree increments), persisted natively across save/load. Visual changes can be applied via `twdll.campaign_ui.RefreshSettlements()` or `slot:Refresh()`.
- Added `twdll.campaign_ui.RefreshSettlements()` to force an immediate campaign-map visual refresh of all settlement building models without reloading.
- Extended the game's character interface (`CHARACTER_SCRIPT_INTERFACE`) with `GetInfluence()` and `SetInfluence(value)` — dynamically reads or modifies the character's political influence.
- Extended the game's character interface (`CHARACTER_SCRIPT_INTERFACE`) with `SetDefaultBodyGuard(unit_key)` — sets a persistent default bodyguard unit for a general, saved natively with savegames and enforced at all recruitment and replacement choke points.
- Extended the game's character interface (`CHARACTER_SCRIPT_INTERFACE`) with `GetPoliticalParty()` and `SetPoliticalParty(party)` — gets or sets the character's political party allegiance, accepting either a `CAMPAIGN_POLITICAL_PARTY` object or a party record key string.
- Extended the game's faction interface (`FACTION_SCRIPT_INTERFACE`) with `GetPoliticalPartyList()`, `GetPoliticalParty(party_key)`, `GetPrimaryParty()` and `HasPoliticalParties()` for campaign politics, plus a new `CAMPAIGN_POLITICAL_PARTY` script interface (`GetKey`, `GetSenators`, `GetPower`, `IsPrimary`, `SetPrimary`) for the party objects they return. `GetPoliticalPartyList()` returns a native-style party list (`POLITICAL_PARTY_LIST_SCRIPT_INTERFACE`) iterated with `num_items()`, `item_at(index)`, and `is_empty()`.
- Extended the game's region interface (`REGION_SCRIPT_INTERFACE`) with `GetPopulationSurplus()`, `SetPopulationSurplus(value)`, `GetGrowthPoints()`, and `SetGrowthPoints(value)` — dynamically reads or modifies the population surplus (points to expand settlement slots) and growth points of a region.
- Extended the game's faction interface (`FACTION_SCRIPT_INTERFACE`) with `SetCapital(region)` — makes the given region the faction's capital.
- Extended the game's unit interface (`UNIT_SCRIPT_INTERFACE`) with `ConvertUnit(unit_key)` — replaces the unit with a new unit of the given type in the same army, using the engine's native unit conversion path (same as religion/technology upgrades). Health proportion (scaled men count), experience, and combat statistics are preserved, and general bodyguard snapshots are automatically synchronised. The original unit object is destroyed.

### Changed
- `twdll.world.SetMaxTraits([val])`, `twdll.world.SetMaxUnitsInArmy([val])`, `twdll.world.SetMaxUnitsInNavy([val])`, and `twdll.world.SetReinforcementCap([val])` now accept no arguments or `nil` to restore the game's vanilla defaults, and all modified world/engine limits are automatically rolled back to their original vanilla values when the Lua environment is detached/cleaned up.
- `twdll.core.Log` now accepts any number of arguments of any Lua data type (e.g. `nil`, numbers, booleans, tables, userdata), automatically converting them via Lua's `tostring` similar to standard `print(...)`.
- `GetInfluence` / `SetInfluence` replace the legacy Rome 2 character methods (`GetGravitas` / `SetGravitas` and `GetAmbition` / `SetAmbition`).

### Fixed
- Fixed an issue where multiple `package.loadlib` calls across scripts within the same campaign session created duplicate garbage collection proxies, causing premature uninstallation of campaign hooks during gameplay.

## [0.9.0] - 2026-08-06

### Added
- New `twdll.campaign_ui` functions: `SetMaxSlotsMajor` / `SetMaxSlotsMinor` and `GetMaxSlotsMajor` / `GetMaxSlotsMinor` - set/get the building-slot override separately for major (province capital) and minor settlements. The override now distinguishes the two via the settlement's capital flag instead of applying to every settlement.

### Changed
- `ClearMaxSlots` clears both the major and minor overrides.
- Docs build fixed: `custom.css` removed entirely, its rule (`max-width: 75em`) merged into the vendored LDoc stylesheet.
- `AGENTS.md` and `README.md` updated.

### Removed
- `SetMaxSlots` / `GetMaxSlots` removed (0.x, no backward compatibility) - use the `Major` variants instead.

## [0.8.0] - 2026-08-05

### Added
- New `twdll.campaign_ui` functions: `SetMaxSlots`, `GetMaxSlots`, `ClearMaxSlots` — override the maximum number of building slots shown in the settlement panel (`0` restores the game default).
- New `CampaignSettlementCallback::Initialize` hook, installed and uninstalled together with the other campaign hooks; the slot override is re-applied on every settlement panel open/refresh.

### Changed
- `AGENTS.md` and `README.md` updated.

## [0.7.0] - 2026-08-03

### Added
- **Live campaign/battle hooks**: ctor/dtor hooks for the `WORLD`, `CAMPAIGN_UI`, `CAMPAIGN_MODEL` and `BATTLE` (`EMPIREBATTLE::MANAGER`) singletons, installed on first load and uninstalled automatically when the Lua state is collected.
- New `twdll.world` module: `GetFactionCount`, `GetMaxUnitsInArmy` / `SetMaxUnitsInArmy`, `GetMaxUnitsInNavy` / `SetMaxUnitsInNavy`, `GetReinforcementCap` / `SetReinforcementCap` (pass `-1` to restore the game default).
- New `twdll.model` module: `DisbandUnits` — save/load-safe unit removal using the game's own disband path.
- New `twdll.battle` module: `GetBattleInfo` — live battle object, reinforcements manager, cap and queue size.
- New `twdll.campaign_ui` module: `GetMemoryAddress`.
- Extended the game's unit interface (`UNIT_SCRIPT_INTERFACE`) with `GetNumMen` / `SetNumMen`, `GetMaxNumMen` / `SetMaxNumMen`, `GetActionPoints` / `SetActionPoints`.
- Extended the game's faction interface (`FACTION_SCRIPT_INTERFACE`) with `GetTreasury` / `SetTreasury` and `SetFactionLeader` (supports the succession and heir-comes-of-age event variants).
- New Lua runtime signatures: `lua_getfield`, `lua_type`, `lua_settop`.
- Reworked test suite (9 cases: singletons, unit/faction interfaces, `SetFactionLeader`, treasury, `DisbandUnits`, army/navy caps, reinforcement cap, `GetBattleInfo`).

### Changed
- **API restructure**: all modules now live under a single `twdll` table — `twdll.core`, `twdll.unit`, `twdll.faction`, `twdll.military_force`, `twdll.model`, `twdll.world`, `twdll.battle`, `twdll.campaign_ui`. Old flat entry points moved accordingly (`twdll.Log` → `twdll.core.Log`, `twdll.set_max_units_in_army` → `twdll.world.SetMaxUnitsInArmy`).
- Property accessors rewritten from macros to template `Property` / `Getter` / `GlobalGetter` classes, with offset-based getters for embedded fields.
- Hooks install once per Lua state instead of on every DLL load.
- Build/tooling: MSVC toolset bumped to 14.51, GH Actions submodule init fixes, new CodeQL workflow, `tools/twdll.ps1` sets CPU affinity on Win11, docs build fixes.

### Removed
- The `twdll_character` and `twdll_battle_unit` modules are no longer registered in the new single-table layout.

## [0.6.1] - 2026-05-11

### Fixed
- Just another repo cleanup testing the release.

## [0.6.0] - 2026-05-06

### Added
- **Multi-Game Support**: Seamlessly build and run for both Rome 2 and Attila.
- **Pro Architecture**: Struct-based memory mapping with `#pragma pack(1)` and compile-time `static_assert` safety guards.
- **Zero-Boilerplate API**: Automated Lua property mapping via C++ templates/macros.
- **Brand Neutrality**: Renamed all `CA_` prefixes to `TW_` and branding from the API.
- **Clean Build System**: New preset-driven architecture that eliminates IDE target pollution.

## [0.5.0] - 2026-05-01


### Fixed
- Just a repository cleanup that removes the mess I made.

## [0.4.0] - 2025-10-20

### Added
- Added a new faction script interface (`twdll_faction`) with `GetMemoryAddress`, `GetGold`, and `SetGold` functions.

### Fixed
- Corrected documentation generation issues.

### Changed
- The build process now utilizes `CMakePresets` for a more streamlined configuration.

## [0.3.0] - 2025-10-07

### Fixed
- Fixed building for win32 lol

## [0.2.1] - 2025-10-07

### Added
- Added `GetMovementPoints`, `SetMovementPoints`, `GetAmbition`, `SetAmbition`, `GetGravitas`, and `SetGravitas` to the character interface.

## [0.2.0-alpha.1] - 2025-10-06

### Added

### Fixed
- fix!: rename unit str prop to number of man

## [0.1.0-alpha.2] - 2025-10-05

### Fixed
- Documentation now takes into account first arguments.


## [0.1.0-alpha.1] - 2025-10-05

### Added
- Merged battle_unit_stats_functions into battle_unit_functions; stats are now accessible via twdll_battle_unit, and the separate twdll_battle_unit_stats module has been removed.

### Fixed
- Various bugs
