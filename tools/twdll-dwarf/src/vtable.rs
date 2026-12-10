//! ELF `.symtab` `_ZTV*` vtable scanner and Itanium C++ vtable name parser.

use object::{Object, ObjectSection, ObjectSymbol, SectionKind, SymbolKind};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug)]
pub struct SecondaryVtableInfo {
    pub offset_to_top: i64,
    pub vtable_address: u64,
    pub slot_targets: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct ZtvSymbolInfo {
    pub symbol_name: String,
    pub vtable_address: u64,
    pub slot_targets: Vec<u64>,
    pub secondary_vtables: Vec<SecondaryVtableInfo>,
}

#[derive(Default)]
pub struct ElfVtableIndex {
    pub ztvs: Vec<ZtvSymbolInfo>,
    pub ztv_by_class: HashMap<String, usize>,
    pub ztv_by_mangled_key: HashMap<String, usize>,
    pub pure_virtual_addrs: HashSet<u64>,
    pub func_sym_by_addr: HashMap<u64, String>,
    pub data_sym_by_name: HashMap<String, u64>,
    pub data_sym_size_by_name_addr: HashMap<(String, u64), u64>,
    pub data_sym_size_by_addr: HashMap<u64, u64>,
    pub ctor_sym_names: HashSet<String>,
}

fn is_indexable_data_symbol(name: &str, addr: u64, kind: SymbolKind) -> bool {
    addr != 0
        && !name.is_empty()
        && matches!(kind, SymbolKind::Data | SymbolKind::Unknown)
        && !name.starts_with("_ZTV")
        && !name.starts_with("_ZTI")
}

fn is_itanium_ctor_symbol(name: &str, addr: u64, kind: SymbolKind) -> bool {
    addr != 0
        && kind == SymbolKind::Text
        && name.starts_with("_Z")
        && (name.contains("C1E") || name.contains("C2E"))
}

fn parse_len_ident(s: &str) -> Option<(String, &str)> {
    let mut idx = 0;
    for (i, ch) in s.char_indices() {
        if ch.is_ascii_digit() {
            idx = i + 1;
        } else {
            break;
        }
    }
    if idx == 0 {
        return None;
    }
    let len: usize = s[..idx].parse().ok()?;
    let after = &s[idx..];
    if after.len() < len {
        return None;
    }
    Some((after[..len].to_string(), &after[len..]))
}

pub fn parse_itanium_ztv_name(sym: &str) -> Option<String> {
    let rest = sym.strip_prefix("_ZTV")?;
    if let Some(mut inner) = rest.strip_prefix('N') {
        let mut parts = Vec::new();
        while !inner.is_empty() && !inner.starts_with('E') {
            if let Some(rem) = inner.strip_prefix("St") {
                parts.push("std".to_string());
                inner = rem;
                continue;
            }
            if let Some((ident, rem)) = parse_len_ident(inner) {
                parts.push(ident);
                inner = rem;
            } else {
                return None;
            }
        }
        if inner == "E" && !parts.is_empty() {
            return Some(parts.join("::"));
        }
        None
    } else {
        let (ident, rem) = parse_len_ident(rest)?;
        if rem.is_empty() { Some(ident) } else { None }
    }
}

pub fn parse_itanium_ztv_mangled_key(sym: &str) -> Option<String> {
    let base = sym.split('@').next().unwrap_or(sym);
    let rest = base.strip_prefix("_ZTV")?;
    if rest.is_empty() || rest.starts_with('Z') {
        return None;
    }
    if let Some(inner) = rest.strip_prefix('N') {
        let key = inner.strip_suffix('E')?;
        (!key.is_empty()).then(|| key.to_string())
    } else if rest.starts_with(|c: char| c.is_ascii_digit() || c == 'S') {
        Some(rest.to_string())
    } else {
        None
    }
}

fn is_valid_vtable_slot_target(
    val: u64,
    exec_ranges: &[(u64, u64)],
    func_sym_by_addr: &HashMap<u64, String>,
    pure_virtual_addrs: &HashSet<u64>,
) -> bool {
    val != 0
        && (func_sym_by_addr.contains_key(&val)
            || pure_virtual_addrs.contains(&val)
            || exec_ranges
                .iter()
                .any(|&(start, end)| val >= start && val < end))
}

pub fn build_elf_vtable_index(obj: &object::File<'_>) -> ElfVtableIndex {
    let mut ztv_raw: Vec<(String, u64, u64)> = Vec::new();
    let mut seen_ztv_addrs: HashSet<u64> = HashSet::new();
    let mut rtti_addrs: HashSet<u64> = HashSet::new();
    let mut pure_virtual_addrs: HashSet<u64> = HashSet::new();
    let mut func_sym_by_addr: HashMap<u64, String> = HashMap::new();
    let mut data_sym_by_name: HashMap<String, u64> = HashMap::new();
    let mut data_sym_size_by_name_addr: HashMap<(String, u64), u64> = HashMap::new();
    let mut data_sym_size_by_addr: HashMap<u64, u64> = HashMap::new();
    let mut ctor_sym_names: HashSet<String> = HashSet::new();

    for sym in obj.symbols() {
        let Ok(name) = sym.name() else { continue };
        let addr = sym.address();
        if !sym.is_undefined()
            && name.starts_with("_ZTV")
            && addr != 0
            && sym.size() >= 24
            && seen_ztv_addrs.insert(addr)
        {
            ztv_raw.push((name.to_string(), addr, sym.size()));
        } else if name.starts_with("_ZTI") && addr != 0 {
            rtti_addrs.insert(addr);
        } else if name.starts_with("__cxa_pure_virtual") && addr != 0 {
            pure_virtual_addrs.insert(addr);
        } else if addr != 0 && !name.is_empty() && sym.kind() == SymbolKind::Text {
            func_sym_by_addr
                .entry(addr)
                .or_insert_with(|| name.to_string());
        }

        if !sym.is_undefined() {
            if is_itanium_ctor_symbol(name, addr, sym.kind()) {
                ctor_sym_names.insert(name.to_string());
            }
            if is_indexable_data_symbol(name, addr, sym.kind()) {
                data_sym_by_name.entry(name.to_string()).or_insert(addr);
                let sz = sym.size();
                if sz > 0 && sym.kind() == SymbolKind::Data {
                    data_sym_size_by_name_addr
                        .entry((name.to_string(), addr))
                        .and_modify(|cur| *cur = (*cur).max(sz))
                        .or_insert(sz);
                    data_sym_size_by_addr
                        .entry(addr)
                        .and_modify(|cur| *cur = (*cur).max(sz))
                        .or_insert(sz);
                }
            }
        }
    }
    for sym in obj.dynamic_symbols() {
        if let Ok(name) = sym.name()
            && name.starts_with("__cxa_pure_virtual")
            && sym.address() != 0
        {
            pure_virtual_addrs.insert(sym.address());
        }
    }

    let exec_ranges: Vec<(u64, u64)> = obj
        .sections()
        .filter_map(|sec| {
            let addr = sec.address();
            let size = sec.size();
            if addr != 0 && size > 0 && sec.kind() == SectionKind::Text {
                Some((addr, addr.saturating_add(size)))
            } else {
                None
            }
        })
        .collect();

    let sections: Vec<(u64, u64, &[u8])> = obj
        .sections()
        .filter_map(|sec| {
            let addr = sec.address();
            let size = sec.size();
            if addr == 0 || size < 8 || sec.kind() == SectionKind::UninitializedData {
                return None;
            }
            let data = sec.data().ok()?;
            if data.len() < 8 {
                return None;
            }
            Some((addr, size, data))
        })
        .collect();

    let read_u64 = |va: u64| -> Option<u64> {
        for &(saddr, ssize, data) in &sections {
            if va >= saddr && va + 8 <= saddr + ssize {
                let off = (va - saddr) as usize;
                let bytes: [u8; 8] = data.get(off..off + 8)?.try_into().ok()?;
                return Some(u64::from_le_bytes(bytes));
            }
        }
        None
    };

    let mut ztvs = Vec::with_capacity(ztv_raw.len());
    let mut ztv_by_class = HashMap::with_capacity(ztv_raw.len());
    let mut ztv_by_mangled_key = HashMap::with_capacity(ztv_raw.len());
    for (sym_name, sym_addr, sym_size) in ztv_raw {
        let total_words = (sym_size / 8) as usize;
        let Some((vptr_addr, slot_targets, secondary_vtables)) = parse_ztv_symbol(
            sym_addr,
            total_words,
            &read_u64,
            &rtti_addrs,
            &exec_ranges,
            &func_sym_by_addr,
            &pure_virtual_addrs,
        ) else {
            continue;
        };

        let idx = ztvs.len();
        if let Some(qn) = parse_itanium_ztv_name(&sym_name) {
            ztv_by_class.entry(qn).or_insert(idx);
        }
        if let Some(mkey) = parse_itanium_ztv_mangled_key(&sym_name) {
            ztv_by_mangled_key.entry(mkey).or_insert(idx);
        }
        ztvs.push(ZtvSymbolInfo {
            symbol_name: sym_name,
            vtable_address: vptr_addr,
            slot_targets,
            secondary_vtables,
        });
    }

    ElfVtableIndex {
        ztvs,
        ztv_by_class,
        ztv_by_mangled_key,
        pure_virtual_addrs,
        func_sym_by_addr,
        data_sym_by_name,
        data_sym_size_by_name_addr,
        data_sym_size_by_addr,
        ctor_sym_names,
    }
}

struct VtableScanCtx<'a, F> {
    read_u64: &'a F,
    rtti_addrs: &'a HashSet<u64>,
    exec_ranges: &'a [(u64, u64)],
    func_sym_by_addr: &'a HashMap<u64, String>,
    pure_virtual_addrs: &'a HashSet<u64>,
}

impl<F: Fn(u64) -> Option<u64>> VtableScanCtx<'_, F> {
    fn is_valid_slot(&self, val: u64) -> bool {
        is_valid_vtable_slot_target(
            val,
            self.exec_ranges,
            self.func_sym_by_addr,
            self.pure_virtual_addrs,
        )
    }

    fn locate_primary_vtable(&self, sym_addr: u64, total_words: usize) -> Option<(usize, bool)> {
        if total_words < 3 {
            return None;
        }
        (self.read_u64)(sym_addr)?;

        for k in 1..total_words {
            let prev = (self.read_u64)(sym_addr + ((k - 1) as u64) * 8)?;
            let cur = (self.read_u64)(sym_addr + (k as u64) * 8)?;
            if prev == 0 && self.rtti_addrs.contains(&cur) {
                return Some((k + 1, true));
            }
        }

        for k in 1..total_words {
            let prev = (self.read_u64)(sym_addr + ((k - 1) as u64) * 8)?;
            let cur = (self.read_u64)(sym_addr + (k as u64) * 8)?;
            if prev == 0
                && cur == 0
                && k + 1 < total_words
                && (self.read_u64)(sym_addr + ((k + 1) as u64) * 8)
                    .is_some_and(|slot0| self.is_valid_slot(slot0))
            {
                return Some((k + 1, false));
            }
        }

        let w0 = (self.read_u64)(sym_addr)?;
        let w1 = (self.read_u64)(sym_addr + 8)?;
        if w0 == 0 && w1 == 0 {
            Some((2, false))
        } else {
            None
        }
    }

    fn is_secondary_header(
        &self,
        word_idx: usize,
        total_words: usize,
        entry_va: u64,
        val: u64,
        has_rtti: bool,
    ) -> bool {
        let off = val as i64;
        if !(word_idx + 1 < total_words && off < 0 && off > -0x10_0000) {
            return false;
        }
        if has_rtti {
            (self.read_u64)(entry_va + 8)
                .is_some_and(|next_val| self.rtti_addrs.contains(&next_val))
        } else {
            word_idx + 2 < total_words
                && (self.read_u64)(entry_va + 8) == Some(0)
                && (self.read_u64)(entry_va + 16).is_some_and(|slot0| self.is_valid_slot(slot0))
        }
    }
}

fn parse_ztv_symbol(
    sym_addr: u64,
    total_words: usize,
    read_u64: &impl Fn(u64) -> Option<u64>,
    rtti_addrs: &HashSet<u64>,
    exec_ranges: &[(u64, u64)],
    func_sym_by_addr: &HashMap<u64, String>,
    pure_virtual_addrs: &HashSet<u64>,
) -> Option<(u64, Vec<u64>, Vec<SecondaryVtableInfo>)> {
    let scan = VtableScanCtx {
        read_u64,
        rtti_addrs,
        exec_ranges,
        func_sym_by_addr,
        pure_virtual_addrs,
    };
    let (start_word_idx, has_rtti) = scan.locate_primary_vtable(sym_addr, total_words)?;
    let vptr_addr = sym_addr + (start_word_idx as u64) * 8;
    let mut slot_targets = Vec::with_capacity(total_words.saturating_sub(start_word_idx));
    let mut word_idx = start_word_idx;

    while word_idx < total_words {
        let entry_va = sym_addr + (word_idx as u64) * 8;
        let Some(val) = (scan.read_u64)(entry_va) else {
            break;
        };
        if scan.is_secondary_header(word_idx, total_words, entry_va, val, has_rtti) {
            break;
        }
        if val != 0 && !scan.is_valid_slot(val) {
            break;
        }
        slot_targets.push(val);
        word_idx += 1;
    }
    while slot_targets.last() == Some(&0) {
        slot_targets.pop();
    }

    let mut secondary_vtables = Vec::new();
    while word_idx + 1 < total_words {
        let entry_va = sym_addr + (word_idx as u64) * 8;
        let Some(val) = (scan.read_u64)(entry_va) else {
            break;
        };
        if scan.is_secondary_header(word_idx, total_words, entry_va, val, has_rtti) {
            let off = val as i64;
            let sec_vptr_addr = entry_va + 0x10;
            word_idx += 2;
            let mut sec_slots = Vec::new();
            while word_idx < total_words {
                let slot_va = sym_addr + (word_idx as u64) * 8;
                let Some(sval) = (scan.read_u64)(slot_va) else {
                    break;
                };
                if scan.is_secondary_header(word_idx, total_words, slot_va, sval, has_rtti) {
                    break;
                }
                if sval != 0 && !scan.is_valid_slot(sval) {
                    break;
                }
                sec_slots.push(sval);
                word_idx += 1;
            }
            while sec_slots.last() == Some(&0) {
                sec_slots.pop();
            }
            if sec_slots.iter().any(|&v| v != 0) {
                secondary_vtables.push(SecondaryVtableInfo {
                    offset_to_top: off,
                    vtable_address: sec_vptr_addr,
                    slot_targets: sec_slots,
                });
            }
            continue;
        }
        word_idx += 1;
    }

    Some((vptr_addr, slot_targets, secondary_vtables))
}

#[cfg(test)]
mod tests {
    use super::{
        is_indexable_data_symbol, is_itanium_ctor_symbol, is_valid_vtable_slot_target,
        parse_itanium_ztv_mangled_key, parse_itanium_ztv_name, parse_ztv_symbol,
    };
    use object::SymbolKind;
    use std::collections::{HashMap, HashSet};

    #[test]
    fn test_parse_itanium_ztv_name() {
        assert_eq!(
            parse_itanium_ztv_name("_ZTVN12EMPIREBATTLE17VICTORY_CONDITIONE").as_deref(),
            Some("EMPIREBATTLE::VICTORY_CONDITION")
        );
        assert_eq!(parse_itanium_ztv_name("_ZTV4UNIT").as_deref(), Some("UNIT"));
        assert_eq!(
            parse_itanium_ztv_name("_ZTVNSt6locale5facetE").as_deref(),
            Some("std::locale::facet")
        );
    }

    #[test]
    fn test_parse_itanium_ztv_mangled_key() {
        assert_eq!(
            parse_itanium_ztv_mangled_key("_ZTV4UNIT").as_deref(),
            Some("4UNIT")
        );
        assert_eq!(
            parse_itanium_ztv_mangled_key("_ZTVN12EMPIREBATTLE17VICTORY_CONDITIONE").as_deref(),
            Some("12EMPIREBATTLE17VICTORY_CONDITION")
        );
        assert_eq!(
            parse_itanium_ztv_mangled_key("_ZTV14SAFER_LISTENERI10UNIT_EVENTE").as_deref(),
            Some("14SAFER_LISTENERI10UNIT_EVENTE")
        );
        assert_eq!(
            parse_itanium_ztv_mangled_key(
                "_ZTVN12EMPIREBATTLE15BASE_SCENE_NODEIN3FOO3BAREEE"
            )
            .as_deref(),
            Some("12EMPIREBATTLE15BASE_SCENE_NODEIN3FOO3BAREE")
        );
        assert_eq!(
            parse_itanium_ztv_mangled_key("_ZTVSt9basic_iosIcSt11char_traitsIcEE@@GLIBCXX_3.4")
                .as_deref(),
            Some("St9basic_iosIcSt11char_traitsIcEE")
        );
        assert_eq!(
            parse_itanium_ztv_mangled_key("_ZTVSi").as_deref(),
            Some("Si")
        );
        assert_eq!(parse_itanium_ztv_mangled_key("_ZTVZ4funcvE5Local"), None);
    }

    #[test]
    fn test_data_and_ctor_symbol_filtering() {
        assert!(is_indexable_data_symbol(
            "_ZN17EMPIRE_APP_MODULE10s_instanceE",
            0x57d0a0,
            SymbolKind::Data
        ));
        assert!(is_indexable_data_symbol(
            "g_unknown_kind_data",
            0x3095a40,
            SymbolKind::Unknown
        ));
        assert!(!is_indexable_data_symbol(
            "_ZTV4UNIT",
            0x37a2fb0,
            SymbolKind::Data
        ));
        assert!(!is_indexable_data_symbol(
            "_ZTI4UNIT",
            0x37a2fc0,
            SymbolKind::Data
        ));
        assert!(!is_indexable_data_symbol("g_zero", 0, SymbolKind::Data));
        assert!(!is_indexable_data_symbol("", 0x1000, SymbolKind::Data));
        assert!(!is_indexable_data_symbol(
            "_ZN4UNIT3fooEv",
            0x401000,
            SymbolKind::Text
        ));

        assert!(is_itanium_ctor_symbol(
            "_ZN15TEMPLATE_HANDLEC1ERKS_",
            0x402000,
            SymbolKind::Text
        ));
        assert!(is_itanium_ctor_symbol(
            "_ZN15TEMPLATE_HANDLEC2EOS_",
            0x402100,
            SymbolKind::Text
        ));
        assert!(!is_itanium_ctor_symbol(
            "_ZN4UNIT3fooEv",
            0x401000,
            SymbolKind::Text
        ));
        assert!(!is_itanium_ctor_symbol(
            "_ZN15TEMPLATE_HANDLEC1ERKS_",
            0,
            SymbolKind::Text
        ));
        assert!(!is_itanium_ctor_symbol(
            "_ZN15TEMPLATE_HANDLEC1ERKS_",
            0x402000,
            SymbolKind::Data
        ));
    }

    #[test]
    fn test_is_valid_vtable_slot_target() {
        let exec_ranges = vec![(0x40_1000u64, 0x200_0000u64)];
        let mut func_syms = HashMap::new();
        func_syms.insert(0x40_2000u64, "_ZN4UNIT3fooEv".to_string());
        let mut pure_virt = HashSet::new();
        pure_virt.insert(0x300_0000u64);

        assert!(is_valid_vtable_slot_target(
            0x40_2000,
            &exec_ranges,
            &func_syms,
            &pure_virt
        ));
        assert!(is_valid_vtable_slot_target(
            0x40_5555,
            &exec_ranges,
            &func_syms,
            &pure_virt
        ));
        assert!(is_valid_vtable_slot_target(
            0x300_0000,
            &exec_ranges,
            &func_syms,
            &pure_virt
        ));
        // Zero, negative offset-to-top, small positive offsets, and .rodata RTTI pointers are rejected
        assert!(!is_valid_vtable_slot_target(
            0,
            &exec_ranges,
            &func_syms,
            &pure_virt
        ));
        assert!(!is_valid_vtable_slot_target(
            (-8i64) as u64,
            &exec_ranges,
            &func_syms,
            &pure_virt
        ));
        assert!(!is_valid_vtable_slot_target(
            (-128i64) as u64,
            &exec_ranges,
            &func_syms,
            &pure_virt
        ));
        assert!(!is_valid_vtable_slot_target(
            128,
            &exec_ranges,
            &func_syms,
            &pure_virt
        ));
        assert!(!is_valid_vtable_slot_target(
            0x37a_2fc0,
            &exec_ranges,
            &func_syms,
            &pure_virt
        ));
    }

    #[test]
    fn test_parse_ztv_symbol_secondary_splitting_padding_and_resync() {
        let sym_addr = 0x37d_1000u64;
        let rtti_addr = 0x380_0000u64;
        let exec_ranges = vec![(0x40_1000u64, 0x200_0000u64)];
        let func_syms = HashMap::new();
        let pure_virt = HashSet::new();
        let mut rtti_addrs = HashSet::new();
        rtti_addrs.insert(rtti_addr);

        let words: Vec<u64> = vec![
            0,
            rtti_addr,
            0x40_2000,
            0x40_2010,
            (-48i64) as u64,
            rtti_addr,
            0x40_3000,
            0x40_3010,
            0,
            0x20,
            (-96i64) as u64,
            rtti_addr,
            0,
            (-128i64) as u64,
            rtti_addr,
            0x40_4000,
        ];
        let read_u64 = |va: u64| -> Option<u64> {
            let off = va.checked_sub(sym_addr)? as usize;
            off.is_multiple_of(8)
                .then(|| words.get(off / 8).copied())
                .flatten()
        };

        let (vptr_addr, primary, secondaries) = parse_ztv_symbol(
            sym_addr,
            words.len(),
            &read_u64,
            &rtti_addrs,
            &exec_ranges,
            &func_syms,
            &pure_virt,
        )
        .expect("expected valid _ZTV");
        assert_eq!(vptr_addr, sym_addr + 0x10);
        assert_eq!(primary, vec![0x40_2000, 0x40_2010]);
        assert_eq!(secondaries.len(), 2);
        assert_eq!(secondaries[0].offset_to_top, -48);
        assert_eq!(secondaries[0].vtable_address, sym_addr + 6 * 8);
        assert_eq!(secondaries[0].slot_targets, vec![0x40_3000, 0x40_3010]);
        assert_eq!(secondaries[1].offset_to_top, -128);
        assert_eq!(secondaries[1].vtable_address, sym_addr + 15 * 8);
        assert_eq!(secondaries[1].slot_targets, vec![0x40_4000]);
    }

    #[test]
    fn test_parse_ztv_symbol_virtual_inheritance_shifted_header() {
        let sym_addr = 0x38e_b280u64;
        let rtti_addr = 0x38e_b7c0u64;
        let exec_ranges = vec![(0x40_1000u64, 0x370_0000u64)];
        let func_syms = HashMap::new();
        let pure_virt = HashSet::new();
        let mut rtti_addrs = HashSet::new();
        rtti_addrs.insert(rtti_addr);

        // Mirrors CAMPAIGN_MISSION_OBJECTIVE_IMPL_DIPLOMACY:
        // [0] vbase_offset = 0, [1] offset_to_top = 0, [2] rtti_ptr, [3..5] primary slots,
        // [5] vcall_offset = -96, [6] offset_to_top = -96, [7] rtti_ptr, [8..10] sec slots
        let words: Vec<u64> = vec![
            0,
            0,
            rtti_addr,
            0x126_69f0,
            0x126_7040,
            (-96i64) as u64,
            (-96i64) as u64,
            rtti_addr,
            0x126_7e20,
            0x126_7eb0,
        ];
        let read_u64 = |va: u64| -> Option<u64> {
            let off = va.checked_sub(sym_addr)? as usize;
            off.is_multiple_of(8)
                .then(|| words.get(off / 8).copied())
                .flatten()
        };

        let (vptr_addr, primary, secondaries) = parse_ztv_symbol(
            sym_addr,
            words.len(),
            &read_u64,
            &rtti_addrs,
            &exec_ranges,
            &func_syms,
            &pure_virt,
        )
        .expect("expected valid virtual-inheritance _ZTV");
        assert_eq!(vptr_addr, sym_addr + 0x18);
        assert_eq!(primary, vec![0x126_69f0, 0x126_7040]);
        assert_eq!(secondaries.len(), 1);
        assert_eq!(secondaries[0].offset_to_top, -96);
        assert_eq!(secondaries[0].vtable_address, sym_addr + 8 * 8);
        assert_eq!(secondaries[0].slot_targets, vec![0x126_7e20, 0x126_7eb0]);
    }

    #[test]
    fn test_parse_ztv_symbol_fno_rtti_and_unreadable_bss() {
        let sym_addr = 0x4be_6d80u64;
        let exec_ranges = vec![(0x40_1000u64, 0x380_0000u64)];
        let func_syms = HashMap::new();
        let pure_virt = HashSet::new();
        let rtti_addrs = HashSet::new();

        // Mirrors Wwise CAkSequenceCtx (-fno-rtti): null RTTI on both primary and secondary
        let words: Vec<u64> = vec![
            0,
            0,
            0x362_c870,
            0x363_1bf0,
            (-24i64) as u64,
            0,
            0x363_1890,
            (-40i64) as u64,
            0,
            0x363_1840,
        ];
        let read_u64 = |va: u64| -> Option<u64> {
            let off = va.checked_sub(sym_addr)? as usize;
            off.is_multiple_of(8)
                .then(|| words.get(off / 8).copied())
                .flatten()
        };

        let (vptr_addr, primary, secondaries) = parse_ztv_symbol(
            sym_addr,
            words.len(),
            &read_u64,
            &rtti_addrs,
            &exec_ranges,
            &func_syms,
            &pure_virt,
        )
        .expect("expected valid -fno-rtti _ZTV");
        assert_eq!(vptr_addr, sym_addr + 0x10);
        assert_eq!(primary, vec![0x362_c870, 0x363_1bf0]);
        assert_eq!(secondaries.len(), 2);
        assert_eq!(secondaries[0].offset_to_top, -24);
        assert_eq!(secondaries[0].vtable_address, sym_addr + 6 * 8);
        assert_eq!(secondaries[0].slot_targets, vec![0x363_1890]);
        assert_eq!(secondaries[1].offset_to_top, -40);
        assert_eq!(secondaries[1].vtable_address, sym_addr + 9 * 8);
        assert_eq!(secondaries[1].slot_targets, vec![0x363_1840]);

        // Unreadable .bss SHT_NOBITS symbol returns None cleanly
        let unreadable = |_: u64| -> Option<u64> { None };
        assert!(
            parse_ztv_symbol(
                0x4c0_bbc0,
                9,
                &unreadable,
                &rtti_addrs,
                &exec_ranges,
                &func_syms,
                &pure_virt,
            )
            .is_none()
        );
    }
}
