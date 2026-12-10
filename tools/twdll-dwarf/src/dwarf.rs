//! Four-pass streaming DWARF v4 and `.symtab` `_ZTV` extractor for `attila_linux_64`.

use fnv::{FnvHashMap, FnvHashSet};
use object::{Object, ObjectSection};
use std::collections::{HashMap, HashSet, VecDeque};

use crate::db::{
    DwarfBatch, EnumeratorRow, FunctionRow, GlobalRow, InlineRow, ParameterRow, SecondaryVtableRow,
    TypeRow, UnitRow, VariableRow, VtableEntryRow,
};
use crate::layout::{RawInheritSpec, RawMemberSpec, is_stl_stub_name, resolve_struct_layout};
use crate::vtable::{ElfVtableIndex, ZtvSymbolInfo, build_elf_vtable_index};

#[derive(Clone, Debug)]
struct CuMember {
    name: String,
    type_off: Option<usize>,
    byte_offset: i64,
    byte_size: Option<i64>,
    bit_offset: Option<i64>,
    data_bit_offset: Option<i64>,
    bit_size: Option<i64>,
    is_artificial: bool,
    is_decl: bool,
}

#[derive(Clone, Debug)]
struct PendingMemberSpec {
    name: String,
    member_type_id: i64,
    byte_offset: i64,
    explicit_byte_size: Option<i64>,
    data_bit_offset: Option<i64>,
    msb_bit_offset: Option<i64>,
    bit_size: Option<i64>,
    is_artificial: bool,
}

#[derive(Clone, Debug)]
struct CuInherit {
    type_off: Option<usize>,
    byte_offset: Option<i64>,
    vbase_vtable_offset: Option<i64>,
    is_virtual: bool,
}

#[derive(Clone, Debug)]
struct CuVirtualMethod {
    subprog_off: usize,
    slot_index: i64,
    name: String,
    linkage_name: Option<String>,
    is_pure_virtual: bool,
}

#[derive(Clone, Debug)]
struct RawDeclParam {
    name: Option<String>,
    type_id: i64,
    is_artificial: bool,
    is_object_pointer: bool,
}

#[derive(Clone, Debug)]
struct RawVtableDecl {
    declaring_class_tid: i64,
    unit_id: i64,
    slot_index: i64,
    method_name: String,
    qualified_name: String,
    linkage_name: Option<String>,
    return_type_id: Option<i64>,
    virtuality: i64,
    is_pure_virtual: bool,
    is_inline: bool,
    is_variadic: bool,
    has_object_pointer: bool,
    decl_file: Option<String>,
    decl_line: Option<i64>,
    params: Vec<RawDeclParam>,
}

#[derive(Clone, Debug)]
struct CuGlobalDecl {
    qual_name: String,
    type_off: Option<usize>,
    linkage_name: Option<String>,
    is_static_member: bool,
}

#[derive(Clone, Debug)]
struct CuGlobalVar {
    name: Option<String>,
    qual_name: String,
    type_off: Option<usize>,
    linkage_name: Option<String>,
    specification_off: Option<usize>,
    abstract_origin_off: Option<usize>,
    addr: Option<u64>,
    is_static_member: bool,
}

#[derive(Clone, Debug)]
struct PendingGlobal {
    unit_id: i64,
    address: u64,
    linkage_name: Option<String>,
    qualified_name: String,
    type_id: i64,
    is_static_member: bool,
}

#[derive(Clone, Debug)]
struct CandidateCopyCtor {
    class_tid: i64,
    has_concrete_def: bool,
    linkage_name: Option<String>,
}

#[derive(Clone, Debug)]
struct CuType {
    kind: &'static str,
    name: Option<String>,
    qual_name: String,
    byte_size: Option<i64>,
    target_off: Option<usize>,
    array_count: Option<i64>,
    containing_off: Option<usize>,
    is_decl: bool,
    has_virtual_method: bool,
    has_destructor: bool,
    has_virtual_dtor: bool,
    members: Vec<CuMember>,
    inherits: Vec<CuInherit>,
    enumerators: Vec<(String, i64)>,
    virtual_methods: Vec<CuVirtualMethod>,
    static_member_linkages: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
struct CuParam {
    name: Option<String>,
    type_off: Option<usize>,
    is_artificial: bool,
    die_off: usize,
    abstract_origin_off: Option<usize>,
    storage_kind: &'static str,
    dwarf_reg: Option<i64>,
    reg_name: Option<String>,
    stack_offset: Option<i64>,
}

#[derive(Clone, Debug)]
struct CuVarRange {
    name: String,
    type_off: Option<usize>,
    range_index: i64,
    start_address: i64,
    end_address: i64,
    storage_kind: &'static str,
    reg_name: Option<String>,
    stack_offset: Option<i64>,
    const_value: Option<i64>,
}

#[derive(Clone, Debug)]
struct CuInline {
    abstract_origin: Option<usize>,
    callee_name: Option<String>,
    start_address: i64,
    end_address: i64,
    call_file: Option<String>,
    call_line: Option<i64>,
}

#[derive(Clone, Debug)]
struct CuSubprog {
    name: Option<String>,
    qual_name: String,
    linkage_name: Option<String>,
    enclosing_type_off: Option<usize>,
    containing_type_off: Option<usize>,
    return_type_off: Option<usize>,
    specification_off: Option<usize>,
    abstract_origin_off: Option<usize>,
    object_pointer_off: Option<usize>,
    low_pc: Option<i64>,
    byte_size: Option<i64>,
    vtable_slot_index: Option<i64>,
    virtuality: i64,
    is_inline: bool,
    is_decl: bool,
    is_variadic: bool,
    is_artificial: bool,
    decl_file: Option<String>,
    decl_line: Option<i64>,
    params: Vec<CuParam>,
    variables: Vec<CuVarRange>,
    inlines: Vec<CuInline>,
}

fn ghidra_reg_name(reg: u16) -> Option<String> {
    gimli::X86_64::register_name(gimli::Register(reg)).map(|s| s.to_ascii_uppercase())
}

fn ref_to_section_offset<R: gimli::Reader<Offset = usize>>(
    unit: &gimli::UnitRef<'_, R>,
    val: &gimli::AttributeValue<R>,
) -> Option<usize> {
    match val {
        gimli::AttributeValue::UnitRef(uo) => Some(uo.to_unit_section_offset(unit).0),
        gimli::AttributeValue::DebugInfoRef(doff) => Some(doff.0),
        _ => None,
    }
}

fn eval_member_location<R: gimli::Reader<Offset = usize>>(
    unit: &gimli::UnitRef<'_, R>,
    val: &gimli::AttributeValue<R>,
) -> (Option<i64>, Option<i64>) {
    match val {
        gimli::AttributeValue::Udata(v) => (Some(*v as i64), None),
        gimli::AttributeValue::Sdata(v) => (Some(*v), None),
        gimli::AttributeValue::Exprloc(expr) => {
            let mut ops = expr.clone().operations(unit.encoding());
            let mut ops_vec = Vec::new();
            while let Ok(Some(op)) = ops.next() {
                ops_vec.push(op);
            }
            if ops_vec.len() == 1 {
                match ops_vec[0] {
                    gimli::Operation::PlusConstant { value }
                    | gimli::Operation::UnsignedConstant { value } => {
                        return (Some(value as i64), None);
                    }
                    gimli::Operation::SignedConstant { value } => return (Some(value), None),
                    _ => {}
                }
            }
            // Virtual base vtable offset pattern: `Pick(0), Deref(..), UnsignedConstant(off), Minus, ...`
            for window in ops_vec.windows(2) {
                if let (gimli::Operation::UnsignedConstant { value }, gimli::Operation::Minus) =
                    (&window[0], &window[1])
                {
                    return (None, Some(*value as i64));
                }
            }
            (None, None)
        }
        _ => (None, None),
    }
}

fn eval_vtable_slot<R: gimli::Reader<Offset = usize>>(
    unit: &gimli::UnitRef<'_, R>,
    val: &gimli::AttributeValue<R>,
) -> Option<i64> {
    match val {
        gimli::AttributeValue::Udata(v) => Some(*v as i64),
        gimli::AttributeValue::Sdata(v) => Some(*v),
        gimli::AttributeValue::Exprloc(expr) => {
            let mut ops = expr.clone().operations(unit.encoding());
            while let Ok(Some(op)) = ops.next() {
                match op {
                    gimli::Operation::UnsignedConstant { value }
                    | gimli::Operation::PlusConstant { value } => return Some(value as i64),
                    gimli::Operation::SignedConstant { value } => return Some(value),
                    _ => {}
                }
            }
            None
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug)]
struct FuncCfaInfo {
    start: u64,
    end: u64,
    rsp_cfa: Option<i64>,
    rbp_cfa: Option<i64>,
}

struct EhCfaIndex {
    entries: Vec<FuncCfaInfo>,
}

impl EhCfaIndex {
    fn from_elf(obj: &object::File<'_>) -> Self {
        use gimli::{BaseAddresses, CfaRule, CieOrFde, EhFrame, UnwindContext, UnwindSection};
        let Some(sec) = obj.section_by_name(".eh_frame") else {
            return Self {
                entries: Vec::new(),
            };
        };
        let Ok(data) = sec.uncompressed_data() else {
            return Self {
                entries: Vec::new(),
            };
        };
        let eh_frame = EhFrame::new(data.as_ref(), gimli::RunTimeEndian::Little);
        let mut bases = BaseAddresses::default().set_eh_frame(sec.address());
        if let Some(text_sec) = obj.section_by_name(".text") {
            bases = bases.set_text(text_sec.address());
        }
        if let Some(got_sec) = obj.section_by_name(".got") {
            bases = bases.set_got(got_sec.address());
        }

        let mut entries = Vec::new();
        let mut ctx = UnwindContext::new();
        let mut iter = eh_frame.entries(&bases);
        while let Ok(Some(entry)) = iter.next() {
            if let CieOrFde::Fde(partial) = entry
                && let Ok(fde) = partial.parse(|_, b, off| eh_frame.cie_from_offset(b, off))
            {
                let start = fde.initial_address();
                let end = start.saturating_add(fde.len());
                let mut rsp_cfa: Option<i64> = None;
                let mut rbp_cfa: Option<i64> = None;
                if let Ok(mut rows) = fde.rows(&eh_frame, &bases, &mut ctx) {
                    while let Ok(Some(row)) = rows.next_row() {
                        if let CfaRule::RegisterAndOffset { register, offset } = row.cfa() {
                            if register.0 == 7 {
                                rsp_cfa = Some(rsp_cfa.map_or(*offset, |m| m.max(*offset)));
                            } else if register.0 == 6 {
                                rbp_cfa = Some(*offset);
                            }
                        }
                    }
                }
                if rsp_cfa.is_some() || rbp_cfa.is_some() {
                    entries.push(FuncCfaInfo {
                        start,
                        end,
                        rsp_cfa,
                        rbp_cfa,
                    });
                }
            }
        }
        entries.sort_unstable_by_key(|e| e.start);
        Self { entries }
    }

    fn lookup(&self, addr: u64) -> (i64, i64) {
        let idx = self.entries.partition_point(|e| e.start <= addr);
        if idx > 0 {
            let e = self.entries[idx - 1];
            if addr < e.end {
                return (e.rsp_cfa.unwrap_or(8), e.rbp_cfa.unwrap_or(16));
            }
        }
        (8, 16)
    }
}

#[derive(Clone, Copy, Debug)]
struct FrameCfaContext {
    fb_adjust: i64,
    rsp_cfa: i64,
    rbp_cfa: i64,
}

fn eval_frame_base_cfa_context<R: gimli::Reader<Offset = usize>>(
    unit: &gimli::UnitRef<'_, R>,
    val: &gimli::AttributeValue<R>,
    rsp_cfa: i64,
    rbp_cfa: i64,
) -> FrameCfaContext {
    let mut fb_adjust = 8;
    if let gimli::AttributeValue::Exprloc(expr) = val {
        let mut ops = expr.clone().operations(unit.encoding());
        while let Ok(Some(op)) = ops.next() {
            match op {
                gimli::Operation::CallFrameCFA => {
                    fb_adjust = 8;
                    break;
                }
                gimli::Operation::Register {
                    register: gimli::Register(7),
                } => {
                    fb_adjust = 8 - rsp_cfa;
                    break;
                }
                gimli::Operation::Register {
                    register: gimli::Register(6),
                } => {
                    fb_adjust = 8 - rbp_cfa;
                    break;
                }
                gimli::Operation::RegisterOffset {
                    register: gimli::Register(7),
                    offset,
                    ..
                } => {
                    fb_adjust = offset + 8 - rsp_cfa;
                    break;
                }
                gimli::Operation::RegisterOffset {
                    register: gimli::Register(6),
                    offset,
                    ..
                } => {
                    fb_adjust = offset + 8 - rbp_cfa;
                    break;
                }
                _ => {}
            }
        }
    }
    FrameCfaContext {
        fb_adjust,
        rsp_cfa,
        rbp_cfa,
    }
}

#[derive(Clone, Debug)]
struct ParsedExprLoc {
    storage_kind: &'static str,
    dwarf_reg: Option<i64>,
    reg_name: Option<String>,
    stack_offset: Option<i64>,
    const_value: Option<i64>,
}

fn parse_single_expr<R: gimli::Reader<Offset = usize>>(
    unit: &gimli::UnitRef<'_, R>,
    expr: gimli::Expression<R>,
    cfa_ctx: FrameCfaContext,
) -> ParsedExprLoc {
    let mut ops = expr.operations(unit.encoding());
    let mut reg: Option<u16> = None;
    let mut fb_off: Option<i64> = None;
    let mut const_val: Option<i64> = None;
    let mut has_stack_val = false;

    while let Ok(Some(op)) = ops.next() {
        match op {
            gimli::Operation::Register { register } if reg.is_none() && fb_off.is_none() => {
                reg = Some(register.0);
            }
            gimli::Operation::FrameOffset { offset } if fb_off.is_none() && reg.is_none() => {
                fb_off = Some(offset + cfa_ctx.fb_adjust);
            }
            gimli::Operation::RegisterOffset {
                register: gimli::Register(7),
                offset,
                ..
            } if fb_off.is_none() && reg.is_none() => {
                fb_off = Some(offset + 8 - cfa_ctx.rsp_cfa);
            }
            gimli::Operation::RegisterOffset {
                register: gimli::Register(6),
                offset,
                ..
            } if fb_off.is_none() && reg.is_none() => {
                fb_off = Some(offset + 8 - cfa_ctx.rbp_cfa);
            }
            gimli::Operation::UnsignedConstant { value } => {
                const_val = Some(value as i64);
            }
            gimli::Operation::SignedConstant { value } => {
                const_val = Some(value);
            }
            gimli::Operation::StackValue => {
                has_stack_val = true;
            }
            _ => {}
        }
    }

    if has_stack_val && const_val.is_some() {
        return ParsedExprLoc {
            storage_kind: "constant",
            dwarf_reg: None,
            reg_name: None,
            stack_offset: None,
            const_value: const_val,
        };
    }
    if let Some(r) = reg {
        return ParsedExprLoc {
            storage_kind: "register",
            dwarf_reg: Some(i64::from(r)),
            reg_name: ghidra_reg_name(r),
            stack_offset: None,
            const_value: None,
        };
    }
    if let Some(off) = fb_off {
        return ParsedExprLoc {
            storage_kind: "stack",
            dwarf_reg: None,
            reg_name: None,
            stack_offset: Some(off),
            const_value: None,
        };
    }
    ParsedExprLoc {
        storage_kind: "none",
        dwarf_reg: None,
        reg_name: None,
        stack_offset: None,
        const_value: None,
    }
}

fn resolve_param_location<R: gimli::Reader<Offset = usize>>(
    unit: &gimli::UnitRef<'_, R>,
    val: gimli::AttributeValue<R>,
    low_pc: Option<i64>,
    cfa_ctx: FrameCfaContext,
) -> ParsedExprLoc {
    match val {
        gimli::AttributeValue::Exprloc(expr) => parse_single_expr(unit, expr, cfa_ctx),
        other => {
            if let Ok(Some(off)) = unit.attr_locations_offset(other)
                && let Ok(mut locs) = unit.locations(off)
            {
                let mut first: Option<ParsedExprLoc> = None;
                while let Ok(Some(loc)) = locs.next() {
                    let parsed = parse_single_expr(unit, loc.data, cfa_ctx);
                    if parsed.storage_kind == "none" {
                        continue;
                    }
                    if let Some(pc) = low_pc
                        && (loc.range.begin as i64) <= pc
                        && pc < (loc.range.end as i64)
                    {
                        return parsed;
                    }
                    if first.is_none() {
                        first = Some(parsed);
                    }
                }
                if let Some(f) = first {
                    return f;
                }
            }
            ParsedExprLoc {
                storage_kind: "none",
                dwarf_reg: None,
                reg_name: None,
                stack_offset: None,
                const_value: None,
            }
        }
    }
}

fn resolve_variable_ranges<R: gimli::Reader<Offset = usize>>(
    unit: &gimli::UnitRef<'_, R>,
    name: String,
    type_off: Option<usize>,
    val: gimli::AttributeValue<R>,
    func_low_pc: i64,
    func_high_pc: i64,
    cfa_ctx: FrameCfaContext,
) -> Vec<CuVarRange> {
    let mut out = Vec::new();
    match val {
        gimli::AttributeValue::Exprloc(expr) => {
            let parsed = parse_single_expr(unit, expr, cfa_ctx);
            if parsed.storage_kind != "none" {
                out.push(CuVarRange {
                    name,
                    type_off,
                    range_index: 0,
                    start_address: func_low_pc,
                    end_address: func_high_pc.max(func_low_pc + 1),
                    storage_kind: parsed.storage_kind,
                    reg_name: parsed.reg_name,
                    stack_offset: parsed.stack_offset,
                    const_value: parsed.const_value,
                });
            }
        }
        other => {
            if let Ok(Some(off)) = unit.attr_locations_offset(other)
                && let Ok(mut locs) = unit.locations(off)
            {
                let mut idx = 0i64;
                while let Ok(Some(loc)) = locs.next() {
                    let start = loc.range.begin as i64;
                    let end = loc.range.end as i64;
                    if end <= start || start < func_low_pc {
                        continue;
                    }
                    let parsed = parse_single_expr(unit, loc.data, cfa_ctx);
                    if parsed.storage_kind != "none" {
                        out.push(CuVarRange {
                            name: name.clone(),
                            type_off,
                            range_index: idx,
                            start_address: start,
                            end_address: end,
                            storage_kind: parsed.storage_kind,
                            reg_name: parsed.reg_name,
                            stack_offset: parsed.stack_offset,
                            const_value: parsed.const_value,
                        });
                        idx += 1;
                    }
                }
            }
        }
    }
    out
}

fn file_path_from_unit<R: gimli::Reader<Offset = usize>>(
    unit: &gimli::UnitRef<'_, R>,
    file_index: u64,
) -> Option<String> {
    let header = unit.line_program.as_ref()?.header();
    let file = header.file(file_index)?;
    let file_str = unit.attr_string(file.path_name()).ok()?;
    let file_name = file_str.to_string().ok()?;
    if let Some(dir_attr) = file.directory(header)
        && let Ok(dir_s) = unit.attr_string(dir_attr)
        && let Ok(dir_name) = dir_s.to_string()
        && !dir_name.is_empty()
    {
        return Some(format!("{dir_name}/{file_name}"));
    }
    Some(file_name.to_string())
}

fn parse_op_addr_expr<R: gimli::Reader<Offset = usize>>(
    expr: gimli::Expression<R>,
    encoding: gimli::Encoding,
) -> Option<u64> {
    let mut ops = expr.operations(encoding);
    let first = ops.next().ok()??;
    if !matches!(ops.next(), Ok(None)) {
        return None;
    }
    match first {
        gimli::Operation::Address { address } if address != 0 => Some(address),
        _ => None,
    }
}

fn parse_op_addr<R: gimli::Reader<Offset = usize>>(
    unit: &gimli::UnitRef<'_, R>,
    val: &gimli::AttributeValue<R>,
) -> Option<u64> {
    match val {
        gimli::AttributeValue::Exprloc(expr) => parse_op_addr_expr(expr.clone(), unit.encoding()),
        gimli::AttributeValue::Block(bytes) => {
            parse_op_addr_expr(gimli::Expression(bytes.clone()), unit.encoding())
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_cu_node<R: gimli::Reader<Offset = usize>>(
    unit_id: i64,
    unit: &gimli::UnitRef<'_, R>,
    node: gimli::EntriesTreeNode<'_, '_, R>,
    ns_stack: &mut Vec<String>,
    enclosing_type_off: Option<usize>,
    in_function_scope: bool,
    eh_cfa: &EhCfaIndex,
    cu_types: &mut FnvHashMap<usize, CuType>,
    cu_subprogs: &mut FnvHashMap<usize, CuSubprog>,
    cu_global_decls: &mut FnvHashMap<usize, CuGlobalDecl>,
    cu_globals: &mut Vec<CuGlobalVar>,
) {
    let entry = node.entry();
    let tag = entry.tag();
    let off = entry.offset().to_unit_section_offset(unit).0;

    let mut name: Option<String> = None;
    let mut linkage_name: Option<String> = None;
    let mut is_decl = false;
    let mut is_artificial = false;
    let mut byte_size: Option<i64> = None;
    let mut type_off: Option<usize> = None;
    let mut containing_off: Option<usize> = None;
    let mut specification_off: Option<usize> = None;
    let mut abstract_origin_off: Option<usize> = None;
    let mut object_pointer_off: Option<usize> = None;
    let mut low_pc: Option<i64> = None;
    let mut high_pc_size: Option<i64> = None;
    let mut virtuality: i64 = 0;
    let mut vtable_slot_index: Option<i64> = None;
    let mut is_inline = false;
    let mut frame_base_attr: Option<gimli::AttributeValue<R>> = None;
    let mut location_attr: Option<gimli::AttributeValue<R>> = None;
    let mut decl_file: Option<String> = None;
    let mut decl_line: Option<i64> = None;

    for attr in entry.attrs() {
        match attr.name() {
            gimli::DW_AT_name => {
                if let Ok(s) = unit.attr_string(attr.value())
                    && let Ok(st) = s.to_string()
                {
                    name = Some(st.to_string());
                }
            }
            gimli::DW_AT_linkage_name | gimli::DW_AT_MIPS_linkage_name => {
                if let Ok(s) = unit.attr_string(attr.value())
                    && let Ok(st) = s.to_string()
                {
                    linkage_name = Some(st.to_string());
                }
            }
            gimli::DW_AT_declaration => {
                if let gimli::AttributeValue::Flag(f) = attr.value() {
                    is_decl = f;
                }
            }
            gimli::DW_AT_artificial => {
                if let gimli::AttributeValue::Flag(f) = attr.value() {
                    is_artificial = f;
                }
            }
            gimli::DW_AT_byte_size => {
                byte_size = attr.udata_value().map(|v| v as i64);
            }
            gimli::DW_AT_type => {
                type_off = ref_to_section_offset(unit, &attr.value());
            }
            gimli::DW_AT_containing_type => {
                containing_off = ref_to_section_offset(unit, &attr.value());
            }
            gimli::DW_AT_specification => {
                specification_off = ref_to_section_offset(unit, &attr.value());
            }
            gimli::DW_AT_abstract_origin => {
                abstract_origin_off = ref_to_section_offset(unit, &attr.value());
            }
            gimli::DW_AT_object_pointer => {
                object_pointer_off = ref_to_section_offset(unit, &attr.value());
            }
            gimli::DW_AT_low_pc => {
                if let Ok(Some(addr)) = unit.attr_address(attr.value())
                    && addr != 0
                {
                    low_pc = Some(addr as i64);
                }
            }
            gimli::DW_AT_high_pc => match attr.value() {
                gimli::AttributeValue::Udata(sz) => high_pc_size = Some(sz as i64),
                other => {
                    if let Ok(Some(end_addr)) = unit.attr_address(other)
                        && let Some(start) = low_pc
                        && (end_addr as i64) >= start
                    {
                        high_pc_size = Some((end_addr as i64) - start);
                    }
                }
            },
            gimli::DW_AT_virtuality => {
                if let gimli::AttributeValue::Virtuality(v) = attr.value() {
                    virtuality = i64::from(v.0);
                }
            }
            gimli::DW_AT_vtable_elem_location => {
                vtable_slot_index = eval_vtable_slot(unit, &attr.value());
            }
            gimli::DW_AT_inline => {
                if let gimli::AttributeValue::Inline(inl) = attr.value() {
                    is_inline = inl.0 != 0;
                }
            }
            gimli::DW_AT_frame_base => {
                frame_base_attr = Some(attr.value());
            }
            gimli::DW_AT_location => {
                location_attr = Some(attr.value());
            }
            gimli::DW_AT_decl_file => {
                if let gimli::AttributeValue::FileIndex(fidx) = attr.value() {
                    decl_file = file_path_from_unit(unit, fidx);
                }
            }
            gimli::DW_AT_decl_line => {
                decl_line = attr.udata_value().map(|v| v as i64);
            }
            _ => {}
        }
    }

    // Ubuntu Clang 3.4 emits dummy `DW_AT_vtable_elem_location = DW_OP_constu 0` on
    // every virtual destructor declaration (whereas GCC omits it). Itanium ABI assigns
    // virtual destructors a dual `D1`/`D0` pair recovered directly from `_ZTV` + `.symtab`.
    if name.as_deref().is_some_and(is_destructor_leaf) {
        vtable_slot_index = None;
    }

    let make_qual = |stack: &[String], n: Option<&str>, anon_off: usize| -> String {
        match n {
            Some(s) if !in_function_scope => {
                if stack.is_empty() {
                    s.to_string()
                } else {
                    format!("{}::{s}", stack.join("::"))
                }
            }
            Some(s) => format!("local::{unit_id}::0x{anon_off:x}::{s}"),
            None => format!("anon::{unit_id}::0x{anon_off:x}"),
        }
    };

    match tag {
        gimli::DW_TAG_compile_unit => {
            let mut ch = node.children();
            while let Ok(Some(c)) = ch.next() {
                walk_cu_node(
                    unit_id,
                    unit,
                    c,
                    ns_stack,
                    None,
                    false,
                    eh_cfa,
                    cu_types,
                    cu_subprogs,
                    cu_global_decls,
                    cu_globals,
                );
            }
        }
        gimli::DW_TAG_namespace => {
            ns_stack.push(name.unwrap_or_else(|| "(anonymous namespace)".to_string()));
            let mut ch = node.children();
            while let Ok(Some(c)) = ch.next() {
                walk_cu_node(
                    unit_id,
                    unit,
                    c,
                    ns_stack,
                    enclosing_type_off,
                    in_function_scope,
                    eh_cfa,
                    cu_types,
                    cu_subprogs,
                    cu_global_decls,
                    cu_globals,
                );
            }
            ns_stack.pop();
        }
        gimli::DW_TAG_variable if !in_function_scope => {
            let qual_name = make_qual(ns_stack, name.as_deref(), off);
            let is_static_member = enclosing_type_off.is_some();
            if name.is_some() || type_off.is_some() || linkage_name.is_some() {
                cu_global_decls.insert(
                    off,
                    CuGlobalDecl {
                        qual_name: qual_name.clone(),
                        type_off,
                        linkage_name: linkage_name.clone(),
                        is_static_member,
                    },
                );
            }
            let addr = location_attr.as_ref().and_then(|a| parse_op_addr(unit, a));
            if addr.is_some()
                || linkage_name.is_some()
                || specification_off.is_some()
                || abstract_origin_off.is_some()
            {
                cu_globals.push(CuGlobalVar {
                    name,
                    qual_name,
                    type_off,
                    linkage_name,
                    specification_off,
                    abstract_origin_off,
                    addr,
                    is_static_member,
                });
            }
        }
        gimli::DW_TAG_structure_type
        | gimli::DW_TAG_class_type
        | gimli::DW_TAG_union_type
        | gimli::DW_TAG_enumeration_type => {
            let kind = match tag {
                gimli::DW_TAG_structure_type => "struct",
                gimli::DW_TAG_class_type => "class",
                gimli::DW_TAG_union_type => "union",
                gimli::DW_TAG_enumeration_type => "enum",
                _ => "struct",
            };
            let qual_name = make_qual(ns_stack, name.as_deref(), off);
            let push_name = name.clone().unwrap_or_else(|| format!("anon_0x{off:x}"));

            let mut members = Vec::new();
            let mut inherits = Vec::new();
            let mut enumerators = Vec::new();
            let mut virtual_methods = Vec::new();
            let mut static_member_linkages = Vec::new();
            let mut has_virtual_method = false;
            let mut has_destructor = false;
            let mut has_virtual_dtor = false;
            let mut child_subprogs = Vec::new();

            ns_stack.push(push_name);
            let mut ch = node.children();
            while let Ok(Some(c)) = ch.next() {
                let ctag = c.entry().tag();
                match ctag {
                    gimli::DW_TAG_member => {
                        let moff = c.entry().offset().to_unit_section_offset(unit).0;
                        let mut m_linkage_name: Option<String> = None;
                        let mut m = CuMember {
                            name: String::new(),
                            type_off: None,
                            byte_offset: 0,
                            byte_size: None,
                            bit_offset: None,
                            data_bit_offset: None,
                            bit_size: None,
                            is_artificial: false,
                            is_decl: false,
                        };
                        for a in c.entry().attrs() {
                            match a.name() {
                                gimli::DW_AT_name => {
                                    if let Ok(s) = unit.attr_string(a.value())
                                        && let Ok(st) = s.to_string()
                                    {
                                        m.name = st.to_string();
                                    }
                                }
                                gimli::DW_AT_linkage_name | gimli::DW_AT_MIPS_linkage_name => {
                                    if let Ok(s) = unit.attr_string(a.value())
                                        && let Ok(st) = s.to_string()
                                    {
                                        m_linkage_name = Some(st.to_string());
                                    }
                                }
                                gimli::DW_AT_type => {
                                    m.type_off = ref_to_section_offset(unit, &a.value());
                                }
                                gimli::DW_AT_data_member_location => {
                                    let (bo, _) = eval_member_location(unit, &a.value());
                                    m.byte_offset = bo.unwrap_or(0);
                                }
                                gimli::DW_AT_byte_size => {
                                    m.byte_size = a.udata_value().map(|v| v as i64);
                                }
                                gimli::DW_AT_bit_offset => {
                                    m.bit_offset = a.udata_value().map(|v| v as i64);
                                }
                                gimli::DW_AT_data_bit_offset => {
                                    m.data_bit_offset = a.udata_value().map(|v| v as i64);
                                }
                                gimli::DW_AT_bit_size => {
                                    m.bit_size = a.udata_value().map(|v| v as i64);
                                }
                                gimli::DW_AT_artificial => {
                                    if let gimli::AttributeValue::Flag(f) = a.value() {
                                        m.is_artificial = f;
                                    }
                                }
                                gimli::DW_AT_declaration => {
                                    if let gimli::AttributeValue::Flag(f) = a.value() {
                                        m.is_decl = f;
                                    }
                                }
                                _ => {}
                            }
                        }
                        if m.is_decl && !in_function_scope && !m.name.is_empty() {
                            let qname = format!("{}::{}", ns_stack.join("::"), m.name);
                            cu_global_decls.insert(
                                moff,
                                CuGlobalDecl {
                                    qual_name: qname.clone(),
                                    type_off: m.type_off,
                                    linkage_name: m_linkage_name.clone(),
                                    is_static_member: true,
                                },
                            );
                            if let Some(ref mln) = m_linkage_name {
                                static_member_linkages.push((m.name.clone(), mln.clone()));
                                cu_globals.push(CuGlobalVar {
                                    name: Some(m.name.clone()),
                                    qual_name: qname,
                                    type_off: m.type_off,
                                    linkage_name: m_linkage_name,
                                    specification_off: None,
                                    abstract_origin_off: None,
                                    addr: None,
                                    is_static_member: true,
                                });
                            }
                        }
                        if m.name.is_empty() {
                            if kind == "union" {
                                m.name = format!("anon_arm_{}", members.len());
                            } else {
                                let approx_byte = m
                                    .data_bit_offset
                                    .map(|dbo| dbo.div_euclid(8))
                                    .unwrap_or(m.byte_offset);
                                m.name = format!("anon_member_0x{approx_byte:x}");
                            }
                        }
                        members.push(m);
                    }
                    gimli::DW_TAG_inheritance => {
                        let mut inh = CuInherit {
                            type_off: None,
                            byte_offset: Some(0),
                            vbase_vtable_offset: None,
                            is_virtual: false,
                        };
                        for a in c.entry().attrs() {
                            match a.name() {
                                gimli::DW_AT_type => {
                                    inh.type_off = ref_to_section_offset(unit, &a.value());
                                }
                                gimli::DW_AT_data_member_location => {
                                    let (bo, vbo) = eval_member_location(unit, &a.value());
                                    inh.byte_offset = bo;
                                    inh.vbase_vtable_offset = vbo;
                                }
                                gimli::DW_AT_virtuality => {
                                    if let gimli::AttributeValue::Virtuality(v) = a.value() {
                                        inh.is_virtual = v.0 != 0;
                                    }
                                }
                                _ => {}
                            }
                        }
                        if inh.is_virtual {
                            inh.byte_offset = None;
                        }
                        inherits.push(inh);
                    }
                    gimli::DW_TAG_enumerator => {
                        let mut ename = String::new();
                        let mut eval: i64 = 0;
                        for a in c.entry().attrs() {
                            match a.name() {
                                gimli::DW_AT_name => {
                                    if let Ok(s) = unit.attr_string(a.value())
                                        && let Ok(st) = s.to_string()
                                    {
                                        ename = st.to_string();
                                    }
                                }
                                gimli::DW_AT_const_value => {
                                    eval = a
                                        .sdata_value()
                                        .or_else(|| a.udata_value().map(|u| u as i64))
                                        .unwrap_or(0);
                                }
                                _ => {}
                            }
                        }
                        if !ename.is_empty() {
                            enumerators.push((ename, eval));
                        }
                    }
                    gimli::DW_TAG_subprogram => {
                        let child_off = c.entry().offset().to_unit_section_offset(unit).0;
                        walk_cu_node(
                            unit_id,
                            unit,
                            c,
                            ns_stack,
                            Some(off),
                            in_function_scope,
                            eh_cfa,
                            cu_types,
                            cu_subprogs,
                            cu_global_decls,
                            cu_globals,
                        );
                        child_subprogs.push(child_off);
                    }
                    _ => {
                        walk_cu_node(
                            unit_id,
                            unit,
                            c,
                            ns_stack,
                            Some(off),
                            in_function_scope,
                            eh_cfa,
                            cu_types,
                            cu_subprogs,
                            cu_global_decls,
                            cu_globals,
                        );
                    }
                }
            }
            ns_stack.pop();

            for sp_off in &child_subprogs {
                if let Some(sp) = cu_subprogs.get(sp_off) {
                    let is_dtor = sp.name.as_deref().is_some_and(is_destructor_leaf);
                    if is_dtor {
                        has_destructor = true;
                    }
                    if sp.virtuality != 0 {
                        has_virtual_method = true;
                        if is_dtor {
                            has_virtual_dtor = true;
                        }
                        if let Some(slot) = sp.vtable_slot_index {
                            virtual_methods.push(CuVirtualMethod {
                                subprog_off: *sp_off,
                                slot_index: slot,
                                name: sp.name.clone().unwrap_or_else(|| format!("vfunc_{slot}")),
                                linkage_name: sp.linkage_name.clone(),
                                is_pure_virtual: sp.virtuality == 2,
                            });
                        }
                    }
                }
            }

            cu_types.insert(
                off,
                CuType {
                    kind,
                    name,
                    qual_name,
                    byte_size,
                    target_off: type_off,
                    array_count: None,
                    containing_off,
                    is_decl,
                    has_virtual_method,
                    has_destructor,
                    has_virtual_dtor,
                    members,
                    inherits,
                    enumerators,
                    virtual_methods,
                    static_member_linkages,
                },
            );
        }
        gimli::DW_TAG_base_type
        | gimli::DW_TAG_unspecified_type
        | gimli::DW_TAG_typedef
        | gimli::DW_TAG_pointer_type
        | gimli::DW_TAG_reference_type
        | gimli::DW_TAG_rvalue_reference_type
        | gimli::DW_TAG_const_type
        | gimli::DW_TAG_volatile_type
        | gimli::DW_TAG_restrict_type
        | gimli::DW_TAG_subroutine_type
        | gimli::DW_TAG_ptr_to_member_type
        | gimli::DW_TAG_array_type => {
            let kind = match tag {
                gimli::DW_TAG_base_type | gimli::DW_TAG_unspecified_type => "primitive",
                gimli::DW_TAG_typedef => "typedef",
                gimli::DW_TAG_pointer_type => "pointer",
                gimli::DW_TAG_reference_type => "reference",
                gimli::DW_TAG_rvalue_reference_type => "rvalue_reference",
                gimli::DW_TAG_const_type => "const",
                gimli::DW_TAG_volatile_type | gimli::DW_TAG_restrict_type => "volatile",
                gimli::DW_TAG_subroutine_type => "subroutine",
                gimli::DW_TAG_ptr_to_member_type => "ptr_to_member",
                gimli::DW_TAG_array_type => "array",
                _ => "primitive",
            };
            let mut array_count: Option<i64> = None;
            if tag == gimli::DW_TAG_array_type {
                let mut total_elems: i64 = 1;
                let mut found_dim = false;
                let mut ch = node.children();
                while let Ok(Some(c)) = ch.next() {
                    if c.entry().tag() == gimli::DW_TAG_subrange_type {
                        for a in c.entry().attrs() {
                            match a.name() {
                                gimli::DW_AT_count => {
                                    if let Some(cnt) = a.udata_value() {
                                        total_elems = total_elems.saturating_mul(cnt as i64);
                                        found_dim = true;
                                    }
                                }
                                gimli::DW_AT_upper_bound => {
                                    if let Some(ub) = a
                                        .udata_value()
                                        .map(|u| u as i64)
                                        .or_else(|| a.sdata_value())
                                        && ub >= 0
                                    {
                                        total_elems = total_elems.saturating_mul(ub + 1);
                                        found_dim = true;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                if found_dim {
                    array_count = Some(total_elems);
                }
            }
            let qual_name = match tag {
                gimli::DW_TAG_base_type | gimli::DW_TAG_unspecified_type => {
                    name.clone().unwrap_or_else(|| "void".to_string())
                }
                gimli::DW_TAG_typedef => make_qual(ns_stack, name.as_deref(), off),
                _ => format!("{kind}::unit{unit_id}::0x{off:x}"),
            };
            let default_size = match kind {
                "pointer" | "reference" | "rvalue_reference" => Some(8),
                "primitive"
                    if tag == gimli::DW_TAG_unspecified_type
                        && qual_name == "decltype(nullptr)" =>
                {
                    byte_size
                        .filter(|&s| s > 0)
                        .or(Some(i64::from(unit.encoding().address_size)))
                }
                _ => byte_size,
            };
            cu_types.insert(
                off,
                CuType {
                    kind,
                    name,
                    qual_name,
                    byte_size: default_size,
                    target_off: type_off,
                    array_count,
                    containing_off,
                    is_decl,
                    has_virtual_method: false,
                    has_destructor: false,
                    has_virtual_dtor: false,
                    members: Vec::new(),
                    inherits: Vec::new(),
                    enumerators: Vec::new(),
                    virtual_methods: Vec::new(),
                    static_member_linkages: Vec::new(),
                },
            );
        }
        gimli::DW_TAG_subprogram => {
            let qual_name = name
                .as_deref()
                .map(|s| {
                    if ns_stack.is_empty() {
                        s.to_string()
                    } else {
                        format!("{}::{s}", ns_stack.join("::"))
                    }
                })
                .unwrap_or_else(|| format!("subprog::unit{unit_id}::0x{off:x}"));

            let mut params = Vec::new();
            let mut variables = Vec::new();
            let mut inlines = Vec::new();
            let mut is_variadic = false;

            let func_low = low_pc.unwrap_or(0);
            let func_high = func_low + high_pc_size.unwrap_or(0);
            let (rsp_cfa, rbp_cfa) = low_pc.map(|pc| eh_cfa.lookup(pc as u64)).unwrap_or((8, 16));
            let cfa_ctx = match &frame_base_attr {
                Some(fb) => eval_frame_base_cfa_context(unit, fb, rsp_cfa, rbp_cfa),
                None => FrameCfaContext {
                    fb_adjust: 8,
                    rsp_cfa,
                    rbp_cfa,
                },
            };

            walk_subprog_body(
                unit_id,
                unit,
                node,
                ns_stack,
                low_pc,
                func_low,
                func_high,
                cfa_ctx,
                true,
                eh_cfa,
                &mut params,
                &mut is_variadic,
                &mut variables,
                &mut inlines,
                cu_types,
                cu_subprogs,
                cu_global_decls,
                cu_globals,
            );

            cu_subprogs.insert(
                off,
                CuSubprog {
                    name,
                    qual_name,
                    linkage_name,
                    enclosing_type_off,
                    containing_type_off: containing_off.or(enclosing_type_off),
                    return_type_off: type_off,
                    specification_off,
                    abstract_origin_off,
                    object_pointer_off,
                    low_pc,
                    byte_size: high_pc_size,
                    vtable_slot_index,
                    virtuality,
                    is_inline,
                    is_decl,
                    is_variadic,
                    is_artificial,
                    decl_file,
                    decl_line,
                    params,
                    variables,
                    inlines,
                },
            );
        }
        _ => {
            let mut ch = node.children();
            while let Ok(Some(c)) = ch.next() {
                walk_cu_node(
                    unit_id,
                    unit,
                    c,
                    ns_stack,
                    enclosing_type_off,
                    in_function_scope,
                    eh_cfa,
                    cu_types,
                    cu_subprogs,
                    cu_global_decls,
                    cu_globals,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_subprog_body<R: gimli::Reader<Offset = usize>>(
    unit_id: i64,
    unit: &gimli::UnitRef<'_, R>,
    node: gimli::EntriesTreeNode<'_, '_, R>,
    ns_stack: &mut Vec<String>,
    low_pc: Option<i64>,
    func_low: i64,
    func_high: i64,
    cfa_ctx: FrameCfaContext,
    is_top_subprog: bool,
    eh_cfa: &EhCfaIndex,
    params: &mut Vec<CuParam>,
    is_variadic: &mut bool,
    variables: &mut Vec<CuVarRange>,
    inlines: &mut Vec<CuInline>,
    cu_types: &mut FnvHashMap<usize, CuType>,
    cu_subprogs: &mut FnvHashMap<usize, CuSubprog>,
    cu_global_decls: &mut FnvHashMap<usize, CuGlobalDecl>,
    cu_globals: &mut Vec<CuGlobalVar>,
) {
    let mut ch = node.children();
    while let Ok(Some(c)) = ch.next() {
        let ctag = c.entry().tag();
        let coff = c.entry().offset().to_unit_section_offset(unit).0;
        match ctag {
            gimli::DW_TAG_formal_parameter if is_top_subprog => {
                let mut pname: Option<String> = None;
                let mut ptype: Option<usize> = None;
                let mut part = false;
                let mut porigin: Option<usize> = None;
                let mut ploc = ParsedExprLoc {
                    storage_kind: "none",
                    dwarf_reg: None,
                    reg_name: None,
                    stack_offset: None,
                    const_value: None,
                };
                for a in c.entry().attrs() {
                    match a.name() {
                        gimli::DW_AT_name => {
                            if let Ok(s) = unit.attr_string(a.value())
                                && let Ok(st) = s.to_string()
                            {
                                pname = Some(st.to_string());
                            }
                        }
                        gimli::DW_AT_type => {
                            ptype = ref_to_section_offset(unit, &a.value());
                        }
                        gimli::DW_AT_artificial => {
                            if let gimli::AttributeValue::Flag(f) = a.value() {
                                part = f;
                            }
                        }
                        gimli::DW_AT_abstract_origin => {
                            porigin = ref_to_section_offset(unit, &a.value());
                        }
                        gimli::DW_AT_location if low_pc.is_some() => {
                            ploc = resolve_param_location(unit, a.value(), low_pc, cfa_ctx);
                        }
                        _ => {}
                    }
                }
                params.push(CuParam {
                    name: pname,
                    type_off: ptype,
                    is_artificial: part,
                    die_off: coff,
                    abstract_origin_off: porigin,
                    storage_kind: ploc.storage_kind,
                    dwarf_reg: ploc.dwarf_reg,
                    reg_name: ploc.reg_name,
                    stack_offset: ploc.stack_offset,
                });
            }
            gimli::DW_TAG_unspecified_parameters if is_top_subprog => {
                *is_variadic = true;
            }
            gimli::DW_TAG_variable => {
                let mut vname: Option<String> = None;
                let mut vtype: Option<usize> = None;
                let mut vloc: Option<gimli::AttributeValue<R>> = None;
                let mut vconst: Option<i64> = None;
                let mut vlinkage: Option<String> = None;
                let mut vspec: Option<usize> = None;
                let mut vorigin: Option<usize> = None;
                for a in c.entry().attrs() {
                    match a.name() {
                        gimli::DW_AT_name => {
                            if let Ok(s) = unit.attr_string(a.value())
                                && let Ok(st) = s.to_string()
                            {
                                vname = Some(st.to_string());
                            }
                        }
                        gimli::DW_AT_type => {
                            vtype = ref_to_section_offset(unit, &a.value());
                        }
                        gimli::DW_AT_location => {
                            vloc = Some(a.value());
                        }
                        gimli::DW_AT_const_value => {
                            vconst = a
                                .sdata_value()
                                .or_else(|| a.udata_value().map(|u| u as i64));
                        }
                        gimli::DW_AT_linkage_name | gimli::DW_AT_MIPS_linkage_name => {
                            if let Ok(s) = unit.attr_string(a.value())
                                && let Ok(st) = s.to_string()
                            {
                                vlinkage = Some(st.to_string());
                            }
                        }
                        gimli::DW_AT_specification => {
                            vspec = ref_to_section_offset(unit, &a.value());
                        }
                        gimli::DW_AT_abstract_origin => {
                            vorigin = ref_to_section_offset(unit, &a.value());
                        }
                        _ => {}
                    }
                }

                let qual_name = match vname.as_deref() {
                    Some(s) => {
                        if ns_stack.is_empty() {
                            s.to_string()
                        } else {
                            format!("{}::{s}", ns_stack.join("::"))
                        }
                    }
                    None => format!("local::{unit_id}::0x{coff:x}"),
                };
                if vname.is_some() || vtype.is_some() || vlinkage.is_some() {
                    cu_global_decls.insert(
                        coff,
                        CuGlobalDecl {
                            qual_name: qual_name.clone(),
                            type_off: vtype,
                            linkage_name: vlinkage.clone(),
                            is_static_member: false,
                        },
                    );
                }

                let op_addr = vloc.as_ref().and_then(|a| parse_op_addr(unit, a));
                if op_addr.is_some() || vlinkage.is_some() {
                    cu_globals.push(CuGlobalVar {
                        name: vname.clone(),
                        qual_name,
                        type_off: vtype,
                        linkage_name: vlinkage,
                        specification_off: vspec,
                        abstract_origin_off: vorigin,
                        addr: op_addr,
                        is_static_member: false,
                    });
                } else if low_pc.is_some()
                    && let Some(vn) = vname
                {
                    if let Some(loc_attr) = vloc {
                        let ranges = resolve_variable_ranges(
                            unit, vn, vtype, loc_attr, func_low, func_high, cfa_ctx,
                        );
                        variables.extend(ranges);
                    } else if let Some(cv) = vconst {
                        variables.push(CuVarRange {
                            name: vn,
                            type_off: vtype,
                            range_index: 0,
                            start_address: func_low,
                            end_address: func_high.max(func_low + 1),
                            storage_kind: "constant",
                            reg_name: None,
                            stack_offset: None,
                            const_value: Some(cv),
                        });
                    }
                }
            }
            gimli::DW_TAG_inlined_subroutine => {
                if low_pc.is_some() {
                    let mut origin: Option<usize> = None;
                    let mut ilow: Option<i64> = None;
                    let mut ihigh_sz: Option<i64> = None;
                    let mut iranges: Option<gimli::RangeListsOffset> = None;
                    let mut cfile: Option<String> = None;
                    let mut cline: Option<i64> = None;
                    for a in c.entry().attrs() {
                        match a.name() {
                            gimli::DW_AT_abstract_origin => {
                                origin = ref_to_section_offset(unit, &a.value());
                            }
                            gimli::DW_AT_low_pc => {
                                if let Ok(Some(addr)) = unit.attr_address(a.value())
                                    && addr != 0
                                {
                                    ilow = Some(addr as i64);
                                }
                            }
                            gimli::DW_AT_high_pc => match a.value() {
                                gimli::AttributeValue::Udata(sz) => ihigh_sz = Some(sz as i64),
                                other => {
                                    if let Ok(Some(end_addr)) = unit.attr_address(other)
                                        && let Some(st) = ilow
                                        && (end_addr as i64) >= st
                                    {
                                        ihigh_sz = Some((end_addr as i64) - st);
                                    }
                                }
                            },
                            gimli::DW_AT_ranges => {
                                if let Ok(Some(roff)) = unit.attr_ranges_offset(a.value()) {
                                    iranges = Some(roff);
                                }
                            }
                            gimli::DW_AT_call_file => {
                                if let gimli::AttributeValue::FileIndex(fidx) = a.value() {
                                    cfile = file_path_from_unit(unit, fidx);
                                }
                            }
                            gimli::DW_AT_call_line => {
                                cline = a.udata_value().map(|v| v as i64);
                            }
                            _ => {}
                        }
                    }
                    if let Some(st) = ilow {
                        let end = st + ihigh_sz.unwrap_or(1).max(1);
                        inlines.push(CuInline {
                            abstract_origin: origin,
                            callee_name: None,
                            start_address: st,
                            end_address: end,
                            call_file: cfile.clone(),
                            call_line: cline,
                        });
                    } else if let Some(roff) = iranges
                        && let Ok(mut riter) = unit.ranges(roff)
                    {
                        while let Ok(Some(r)) = riter.next() {
                            if r.end > r.begin && r.begin != 0 {
                                inlines.push(CuInline {
                                    abstract_origin: origin,
                                    callee_name: None,
                                    start_address: r.begin as i64,
                                    end_address: r.end as i64,
                                    call_file: cfile.clone(),
                                    call_line: cline,
                                });
                            }
                        }
                    }
                }
                walk_subprog_body(
                    unit_id,
                    unit,
                    c,
                    ns_stack,
                    low_pc,
                    func_low,
                    func_high,
                    cfa_ctx,
                    false,
                    eh_cfa,
                    params,
                    is_variadic,
                    variables,
                    inlines,
                    cu_types,
                    cu_subprogs,
                    cu_global_decls,
                    cu_globals,
                );
            }
            gimli::DW_TAG_lexical_block => {
                walk_subprog_body(
                    unit_id,
                    unit,
                    c,
                    ns_stack,
                    low_pc,
                    func_low,
                    func_high,
                    cfa_ctx,
                    false,
                    eh_cfa,
                    params,
                    is_variadic,
                    variables,
                    inlines,
                    cu_types,
                    cu_subprogs,
                    cu_global_decls,
                    cu_globals,
                );
            }
            _ => {
                walk_cu_node(
                    unit_id,
                    unit,
                    c,
                    ns_stack,
                    None,
                    true,
                    eh_cfa,
                    cu_types,
                    cu_subprogs,
                    cu_global_decls,
                    cu_globals,
                );
            }
        }
    }
}

fn unwrap_cv_typedef(cu_types: &FnvHashMap<usize, CuType>, mut off: usize) -> Option<usize> {
    for _ in 0..12 {
        let t = cu_types.get(&off)?;
        if matches!(t.kind, "const" | "volatile" | "typedef") {
            off = t.target_off?;
        } else {
            return Some(off);
        }
    }
    None
}

fn strip_template_args(name: &str) -> &str {
    name.split('<').next().unwrap_or(name)
}

struct AlignedParam<'a> {
    concrete: Option<&'a CuParam>,
    decl: Option<&'a CuParam>,
    mid: Option<&'a CuParam>,
}

fn canonical_param_type_signature(types: &[TypeRow], mut tid: i64) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for _ in 0..16 {
        let t = types.get((tid - 1) as usize)?;
        match t.kind {
            "typedef" | "const" | "volatile" => {
                tid = t.target_type_id?;
            }
            "pointer" | "reference" | "rvalue_reference" => {
                parts.push(t.kind.to_string());
                tid = t.target_type_id?;
            }
            "array" => {
                parts.push(format!("array[{}]", t.array_count.unwrap_or(1)));
                tid = t.target_type_id?;
            }
            _ => {
                parts.push(format!("{}:{}", t.kind, t.qualified_name));
                return Some(parts.join("->"));
            }
        }
    }
    None
}

fn align_concrete_params<'a>(
    sp: &'a CuSubprog,
    spec1: Option<&'a CuSubprog>,
    spec2: Option<&'a CuSubprog>,
    obj_ptr_off: Option<usize>,
    cu_to_global_type: &FnvHashMap<usize, i64>,
    types: &[TypeRow],
) -> Vec<AlignedParam<'a>> {
    let (decl_params, mid_params) = if let Some(s2) = spec2
        && !s2.params.is_empty()
    {
        (s2.params.as_slice(), spec1.map(|s| s.params.as_slice()))
    } else if let Some(s1) = spec1
        && !s1.params.is_empty()
    {
        (s1.params.as_slice(), None)
    } else {
        return sp
            .params
            .iter()
            .map(|p| AlignedParam {
                concrete: Some(p),
                decl: None,
                mid: None,
            })
            .collect();
    };

    if sp.params.is_empty() {
        return decl_params
            .iter()
            .enumerate()
            .map(|(ord, dp)| {
                let mid_p = mid_params.and_then(|ms| {
                    ms.iter()
                        .find(|m| m.abstract_origin_off == Some(dp.die_off))
                        .or_else(|| ms.get(ord))
                });
                AlignedParam {
                    concrete: None,
                    decl: Some(dp),
                    mid: mid_p,
                }
            })
            .collect();
    }

    let underlying_tid = |p: &CuParam| -> Option<i64> {
        p.type_off
            .and_then(|o| cu_to_global_type.get(&o).copied())
            .map(|t| resolve_global_underlying(types, t))
    };
    let canonical_type_name = |p: &CuParam| -> Option<&str> {
        let utid = underlying_tid(p)?;
        types
            .get((utid - 1) as usize)
            .map(|t| t.qualified_name.as_str())
    };
    let deep_type_sig = |p: &CuParam| -> Option<String> {
        let tid = p
            .type_off
            .and_then(|o| cu_to_global_type.get(&o).copied())?;
        canonical_param_type_signature(types, tid)
    };

    let mut used = vec![false; sp.params.len()];
    let mut aligned = Vec::with_capacity(decl_params.len());
    for (ord, dp) in decl_params.iter().enumerate() {
        let mid_p = mid_params.and_then(|ms| {
            ms.iter()
                .find(|m| m.abstract_origin_off == Some(dp.die_off))
                .or_else(|| ms.get(ord))
        });
        let dp_utid = underlying_tid(dp).or_else(|| mid_p.and_then(underlying_tid));
        let dp_qname = canonical_type_name(dp).or_else(|| mid_p.and_then(canonical_type_name));
        let dp_deep = deep_type_sig(dp).or_else(|| mid_p.and_then(deep_type_sig));

        let mut matched_idx = (0..sp.params.len()).find(|&i| {
            !used[i]
                && (sp.params[i].abstract_origin_off == Some(dp.die_off)
                    || mid_p.is_some_and(|m| sp.params[i].abstract_origin_off == Some(m.die_off)))
        });

        if matched_idx.is_none()
            && ord == 0
            && (dp.is_artificial
                || dp.name.as_deref() == Some("this")
                || obj_ptr_off == Some(dp.die_off))
            && let Some(sp_obj) = sp.object_pointer_off
        {
            matched_idx =
                (0..sp.params.len()).find(|&i| !used[i] && sp.params[i].die_off == sp_obj);
        }

        let same_ord_obj_ok = !(ord == 0
            && ord < sp.params.len()
            && sp
                .object_pointer_off
                .is_some_and(|o| sp.params[ord].die_off != o));

        if matched_idx.is_none()
            && ord < sp.params.len()
            && !used[ord]
            && same_ord_obj_ok
            && ((dp_utid.is_some() && underlying_tid(&sp.params[ord]) == dp_utid)
                || (dp_qname.is_some() && canonical_type_name(&sp.params[ord]) == dp_qname)
                || (dp_deep.is_some() && deep_type_sig(&sp.params[ord]) == dp_deep)
                || (dp_utid.is_none() && underlying_tid(&sp.params[ord]).is_none()))
        {
            matched_idx = Some(ord);
        }

        if matched_idx.is_none()
            && let Some(utid) = dp_utid
        {
            matched_idx = (0..sp.params.len())
                .find(|&i| !used[i] && underlying_tid(&sp.params[i]) == Some(utid));
        }

        if matched_idx.is_none()
            && let Some(qname) = dp_qname
        {
            matched_idx = (0..sp.params.len())
                .find(|&i| !used[i] && canonical_type_name(&sp.params[i]) == Some(qname));
        }

        if matched_idx.is_none()
            && let Some(ref dsig) = dp_deep
        {
            matched_idx = (0..sp.params.len())
                .find(|&i| !used[i] && deep_type_sig(&sp.params[i]).as_ref() == Some(dsig));
        }

        let concrete = matched_idx.map(|i| {
            used[i] = true;
            &sp.params[i]
        });
        aligned.push(AlignedParam {
            concrete,
            decl: Some(dp),
            mid: mid_p,
        });
    }

    // Preserve any unmatched concrete `is_artificial` parameters (such as Itanium C2/D2
    // `vtt` / `__vtt_parm` at ordinal 1 in `RSI`) and any other unmatched concrete params.
    let mut art_insert_pos = if aligned.first().is_some_and(|a| {
        a.concrete.is_some_and(|p| p.is_artificial) || a.decl.is_some_and(|p| p.is_artificial)
    }) {
        1
    } else {
        0
    };
    for (i, cp) in sp.params.iter().enumerate() {
        if !used[i] && cp.is_artificial {
            let pos = art_insert_pos.min(aligned.len());
            aligned.insert(
                pos,
                AlignedParam {
                    concrete: Some(cp),
                    decl: None,
                    mid: None,
                },
            );
            art_insert_pos += 1;
            used[i] = true;
        }
    }
    for (i, cp) in sp.params.iter().enumerate() {
        if !used[i] {
            let pos = i.min(aligned.len());
            aligned.insert(
                pos,
                AlignedParam {
                    concrete: Some(cp),
                    decl: None,
                    mid: None,
                },
            );
            used[i] = true;
        }
    }

    aligned
}

fn collect_copy_or_move_ctor_candidates(
    cu_types: &FnvHashMap<usize, CuType>,
    cu_subprogs: &FnvHashMap<usize, CuSubprog>,
) -> Vec<(usize, bool, Option<String>)> {
    let mut concrete_spec_targets: FnvHashSet<usize> = FnvHashSet::default();
    let mut spec_linkages: FnvHashMap<usize, String> = FnvHashMap::default();
    for sp in cu_subprogs.values() {
        if sp.low_pc.is_some() || sp.is_inline {
            if let Some(spec_off) = sp.specification_off {
                concrete_spec_targets.insert(spec_off);
                if let Some(ln) = &sp.linkage_name {
                    spec_linkages.entry(spec_off).or_insert_with(|| ln.clone());
                }
            }
            if let Some(ao_off) = sp.abstract_origin_off {
                concrete_spec_targets.insert(ao_off);
                if let Some(ln) = &sp.linkage_name {
                    spec_linkages.entry(ao_off).or_insert_with(|| ln.clone());
                }
            }
        }
    }

    let mut candidates = Vec::new();
    for (&sp_off, sp) in cu_subprogs {
        if sp.is_artificial {
            continue;
        }
        let Some(cls_off) = sp.enclosing_type_off else {
            continue;
        };
        let Some(cls) = cu_types.get(&cls_off) else {
            continue;
        };
        let (Some(sp_name), Some(cls_name)) = (sp.name.as_deref(), cls.name.as_deref()) else {
            continue;
        };
        if strip_template_args(sp_name) != strip_template_args(cls_name) || sp.params.len() < 2 {
            continue;
        }
        // Check if param[1] (after `this`) is `&Class` or `&&Class` (possibly `const`).
        if let Some(p1_off) = sp.params[1].type_off
            && let Some(p1_t) = cu_types.get(&p1_off)
            && matches!(p1_t.kind, "reference" | "rvalue_reference")
            && let Some(target_off) = p1_t.target_off
            && let Some(unwrapped) = unwrap_cv_typedef(cu_types, target_off)
            && unwrapped == cls_off
        {
            let has_concrete_def =
                sp.low_pc.is_some() || sp.is_inline || concrete_spec_targets.contains(&sp_off);
            let linkage_name = sp
                .linkage_name
                .clone()
                .or_else(|| spec_linkages.get(&sp_off).cloned());
            candidates.push((cls_off, has_concrete_def, linkage_name));
        }
    }
    candidates
}

fn should_replace_global(
    existing: &PendingGlobal,
    candidate: &PendingGlobal,
    types: &[TypeRow],
) -> bool {
    let rank = |g: &PendingGlobal| -> (bool, bool, bool, std::cmp::Reverse<i64>) {
        let is_concrete_non_void = g.type_id != 1
            && types
                .get((g.type_id - 1) as usize)
                .is_some_and(|t| !t.is_declaration);
        (
            is_concrete_non_void,
            g.is_static_member,
            g.linkage_name.is_some(),
            std::cmp::Reverse(g.unit_id),
        )
    };
    rank(candidate) > rank(existing)
}

fn is_reference_global_type(types: &[TypeRow], tid: i64) -> bool {
    let utid = resolve_global_underlying(types, tid);
    types
        .get((utid - 1) as usize)
        .is_some_and(|t| matches!(t.kind, "reference" | "rvalue_reference"))
}

fn has_concrete_element_type(types: &[TypeRow], mut tid: i64) -> bool {
    for _ in 0..12 {
        let Some(t) = types.get((tid - 1) as usize) else {
            return false;
        };
        match t.kind {
            "typedef" | "const" | "volatile" => {
                let Some(next) = t.target_type_id else {
                    return false;
                };
                tid = next;
            }
            "array" => {
                if t.array_count.is_none_or(|c| c <= 0) {
                    return false;
                }
                let Some(next) = t.target_type_id else {
                    return false;
                };
                tid = next;
            }
            "pointer" | "reference" | "rvalue_reference" | "ptr_to_member" => {
                return t.byte_size.is_some_and(|s| s > 0);
            }
            _ => return !t.is_declaration && t.byte_size.is_some_and(|s| s > 0),
        }
    }
    false
}

fn lookup_elf_global_size(
    vtable_index: &ElfVtableIndex,
    addr: u64,
    linkage_name: Option<&str>,
) -> Option<i64> {
    if let Some(ln) = linkage_name
        && let Some(&sz) = vtable_index
            .data_sym_size_by_name_addr
            .get(&(ln.to_string(), addr))
        && sz > 0
    {
        return i64::try_from(sz).ok();
    }
    vtable_index
        .data_sym_size_by_addr
        .get(&addr)
        .copied()
        .filter(|&sz| sz > 0)
        .and_then(|sz| i64::try_from(sz).ok())
}

fn intern_structural_type(
    types: &mut Vec<TypeRow>,
    structural_ids: &mut StructuralTypeIdMap,
    kind: &'static str,
    target_id: Option<i64>,
    array_count: Option<i64>,
    containing_id: Option<i64>,
) -> i64 {
    let key = (kind, target_id, array_count, containing_id);
    if let Some(&tid) = structural_ids.get(&key) {
        return tid;
    }
    let tid = (types.len() as i64) + 1;
    structural_ids.insert(key, tid);
    let target_name = target_id
        .and_then(|id| types.get((id - 1) as usize))
        .map(|t| t.qualified_name.as_str())
        .unwrap_or("void");
    let qual_name = match kind {
        "pointer" => format!("{target_name} *"),
        "reference" => format!("{target_name} &"),
        "rvalue_reference" => format!("{target_name} &&"),
        "const" => format!("const {target_name}"),
        "volatile" => format!("volatile {target_name}"),
        "array" => format!("{target_name}[{}]", array_count.unwrap_or(1)),
        _ => format!("{kind}::synth::{tid}"),
    };
    types.push(TypeRow {
        type_id: tid,
        kind,
        qualified_name: qual_name,
        byte_size: None,
        target_type_id: target_id,
        array_count,
        containing_type_id: containing_id,
        vtable_symbol: None,
        vtable_address: None,
        is_declaration: false,
        is_non_trivial_for_calls: false,
        is_stl_stub: false,
        is_referenced: false,
        abi_class: None,
    });
    tid
}

fn resolve_unbounded_array_global_type(
    types: &mut Vec<TypeRow>,
    structural_ids: &mut StructuralTypeIdMap,
    vtable_index: &ElfVtableIndex,
    addr: u64,
    linkage_name: Option<&str>,
    type_id: i64,
) -> i64 {
    let mut qualifiers: Vec<&'static str> = Vec::new();
    let mut cur = type_id;
    let mut saw_typedef = false;
    let mut unbounded_elem_tid: Option<i64> = None;

    for _ in 0..12 {
        let Some(t) = types.get((cur - 1) as usize) else {
            break;
        };
        match t.kind {
            "const" | "volatile" => {
                if !saw_typedef {
                    qualifiers.push(t.kind);
                }
                let Some(next) = t.target_type_id else {
                    break;
                };
                cur = next;
            }
            "typedef" => {
                saw_typedef = true;
                let Some(next) = t.target_type_id else {
                    break;
                };
                cur = next;
            }
            "array" if t.array_count.is_none() => {
                unbounded_elem_tid = t.target_type_id;
                break;
            }
            _ => break,
        }
    }

    let Some(elem_tid) = unbounded_elem_tid else {
        return type_id;
    };
    if !has_concrete_element_type(types, elem_tid) {
        return type_id;
    }
    let Some(elf_sz) = lookup_elf_global_size(vtable_index, addr, linkage_name) else {
        return type_id;
    };
    let elem_sz = type_byte_size_val(types, elem_tid);
    if elem_sz <= 0 || elf_sz <= 0 || elf_sz % elem_sz != 0 {
        return type_id;
    }
    let derived_count = elf_sz / elem_sz;
    let mut new_tid = intern_structural_type(
        types,
        structural_ids,
        "array",
        Some(elem_tid),
        Some(derived_count),
        None,
    );
    for q in qualifiers.into_iter().rev() {
        new_tid = intern_structural_type(types, structural_ids, q, Some(new_tid), None, None);
    }
    new_tid
}

struct InternCuTypeCtx<'a> {
    cu_types: &'a FnvHashMap<usize, CuType>,
    cu_to_global: &'a mut FnvHashMap<usize, i64>,
    named_ids: &'a mut HashMap<&'static str, HashMap<String, i64>>,
    structural_ids: &'a mut StructuralTypeIdMap,
    types_out: &'a mut Vec<TypeRow>,
}

fn intern_cu_type(ctx: &mut InternCuTypeCtx<'_>, off: usize, depth: usize) -> i64 {
    if let Some(&existing) = ctx.cu_to_global.get(&off) {
        return existing;
    }
    if depth > 48 {
        return 1;
    }
    let Some(ct) = ctx.cu_types.get(&off) else {
        return 1;
    };

    let is_named_kind = matches!(
        ct.kind,
        "struct" | "class" | "union" | "enum" | "primitive" | "typedef"
    );
    if is_named_kind {
        // Coalesce `struct` and `class` under a shared namespace key so forward declarations
        // (`struct Foo;`) and definitions (`class Foo { ... };`) merge to the same type_id.
        let dedup_kind = if ct.kind == "class" {
            "struct"
        } else {
            ct.kind
        };
        if let Some(&tid) = ctx
            .named_ids
            .get(dedup_kind)
            .and_then(|m| m.get(ct.qual_name.as_str()))
        {
            ctx.cu_to_global.insert(off, tid);
            let idx = (tid - 1) as usize;
            if !ct.is_decl && ctx.types_out[idx].is_declaration {
                ctx.types_out[idx].is_declaration = false;
                ctx.types_out[idx].kind = ct.kind;
                if ct.byte_size.is_some() {
                    ctx.types_out[idx].byte_size = ct.byte_size;
                }
            }
            if ct.has_virtual_method || ct.has_destructor {
                ctx.types_out[idx].is_non_trivial_for_calls = true;
            }
            if let Some(toff) = ct.target_off {
                let should_set_target = match ctx.types_out[idx].target_type_id {
                    None => true,
                    Some(old_tid) if ct.kind == "typedef" => {
                        let old_is_anon_decl = ctx.types_out.get((old_tid - 1) as usize).is_some_and(
                            |t| t.is_declaration && t.qualified_name.starts_with("anon::"),
                        );
                        old_is_anon_decl
                            && ctx.cu_types.get(&toff).is_some_and(|new_ct| {
                                !new_ct.is_decl
                                    && matches!(new_ct.kind, "struct" | "class" | "union" | "enum")
                            })
                    }
                    Some(_) => false,
                };
                if should_set_target {
                    let target_id = intern_cu_type(ctx, toff, depth + 1);
                    ctx.types_out[idx].target_type_id = Some(target_id);
                }
            }
            return tid;
        }

        let tid = (ctx.types_out.len() as i64) + 1;
        ctx.named_ids
            .entry(dedup_kind)
            .or_default()
            .insert(ct.qual_name.clone(), tid);
        ctx.cu_to_global.insert(off, tid);

        let direct_non_trivial = ct.has_virtual_method || ct.has_destructor;
        let stl_stub = is_stl_stub_name(&ct.qual_name);

        ctx.types_out.push(TypeRow {
            type_id: tid,
            kind: ct.kind,
            qualified_name: ct.qual_name.clone(),
            byte_size: ct.byte_size,
            target_type_id: None,
            array_count: None,
            containing_type_id: None,
            vtable_symbol: None,
            vtable_address: None,
            is_declaration: ct.is_decl,
            is_non_trivial_for_calls: direct_non_trivial,
            is_stl_stub: stl_stub,
            is_referenced: false,
            abi_class: None,
        });

        if let Some(toff) = ct.target_off {
            let target_id = intern_cu_type(ctx, toff, depth + 1);
            ctx.types_out[(tid - 1) as usize].target_type_id = Some(target_id);
        }
        if let Some(coff) = ct.containing_off {
            let c_id = intern_cu_type(ctx, coff, depth + 1);
            ctx.types_out[(tid - 1) as usize].containing_type_id = Some(c_id);
        }
        tid
    } else {
        let target_id = ct
            .target_off
            .map(|toff| intern_cu_type(ctx, toff, depth + 1));
        let containing_id = ct
            .containing_off
            .map(|coff| intern_cu_type(ctx, coff, depth + 1));
        let key = (ct.kind, target_id, ct.array_count, containing_id);
        if let Some(&tid) = ctx.structural_ids.get(&key) {
            ctx.cu_to_global.insert(off, tid);
            return tid;
        }
        let tid = (ctx.types_out.len() as i64) + 1;
        ctx.structural_ids.insert(key, tid);
        ctx.cu_to_global.insert(off, tid);

        let target_name = target_id
            .and_then(|id| ctx.types_out.get((id - 1) as usize))
            .map(|t| t.qualified_name.as_str())
            .unwrap_or("void");
        let qual_name = match ct.kind {
            "pointer" => format!("{target_name} *"),
            "reference" => format!("{target_name} &"),
            "rvalue_reference" => format!("{target_name} &&"),
            "const" => format!("const {target_name}"),
            "volatile" => format!("volatile {target_name}"),
            "array" => format!("{target_name}[{}]", ct.array_count.unwrap_or(1)),
            _ => ct.qual_name.clone(),
        };
        ctx.types_out.push(TypeRow {
            type_id: tid,
            kind: ct.kind,
            qualified_name: qual_name,
            byte_size: ct.byte_size,
            target_type_id: target_id,
            array_count: ct.array_count,
            containing_type_id: containing_id,
            vtable_symbol: None,
            vtable_address: None,
            is_declaration: false,
            is_non_trivial_for_calls: false,
            is_stl_stub: false,
            is_referenced: false,
            abi_class: None,
        });
        tid
    }
}

fn apply_verified_copy_or_move_ctors(
    types: &mut [TypeRow],
    candidates: &[CandidateCopyCtor],
    ctor_sym_names: &HashSet<String>,
    func_id_by_linkage: &HashMap<String, i64>,
) {
    for c in candidates {
        let verified = c.has_concrete_def
            || c.linkage_name.as_ref().is_some_and(|ln| {
                ctor_sym_names.contains(ln) || func_id_by_linkage.contains_key(ln)
            });
        if verified && let Some(t) = types.get_mut((c.class_tid - 1) as usize) {
            t.is_non_trivial_for_calls = true;
        }
    }
}

fn is_int_or_ptr_abi_param(types: &[TypeRow], tid: i64) -> bool {
    let utid = resolve_global_underlying(types, tid);
    let Some(t) = types.get((utid - 1) as usize) else {
        return false;
    };
    match t.kind {
        "pointer" | "reference" | "rvalue_reference" | "enum" => true,
        "primitive" => t.qualified_name != "void" && !is_float_primitive_name(&t.qualified_name),
        _ => false,
    }
}

fn apply_empirical_rdi_rsi_triviality(
    types: &mut [TypeRow],
    functions: &[FunctionRow],
    func_param0_info: &FnvHashMap<i64, (i64, i64)>,
) {
    let mut witnesses: FnvHashMap<i64, (usize, usize)> = FnvHashMap::default();
    for f in functions {
        if f.is_declaration || f.address.is_none() {
            continue;
        }
        let Some(rt_id) = f.return_type_id else {
            continue;
        };
        let u_rt = resolve_global_underlying(types, rt_id);
        let Some(rt) = types.get((u_rt - 1) as usize) else {
            continue;
        };
        if !matches!(rt.kind, "struct" | "class" | "union")
            || rt.byte_size.is_none_or(|sz| sz <= 0 || sz > 16)
        {
            continue;
        }
        let Some(&(reg, param0_tid)) = func_param0_info.get(&f.function_id) else {
            continue;
        };
        if !is_int_or_ptr_abi_param(types, param0_tid) {
            continue;
        }
        let entry = witnesses.entry(u_rt).or_insert((0, 0));
        if reg == 5 {
            entry.0 += 1;
        } else if reg == 4 {
            entry.1 += 1;
        }
    }
    for (u_rt, (rdi_count, rsi_count)) in witnesses {
        if let Some(t) = types.get_mut((u_rt - 1) as usize) {
            if rdi_count > 0 && rsi_count == 0 {
                t.is_non_trivial_for_calls = false;
            } else if rsi_count > 0 && rdi_count == 0 {
                t.is_non_trivial_for_calls = true;
            }
        }
    }
}

fn resolve_ptr_to_member_sizes(types: &mut [TypeRow]) {
    let target_kinds: Vec<(&'static str, Option<i64>, Option<i64>)> = types
        .iter()
        .map(|t| (t.kind, t.byte_size, t.target_type_id))
        .collect();
    for (idx, &(kind, byte_size, target_type_id)) in target_kinds.iter().enumerate() {
        if kind != "ptr_to_member" || byte_size.is_some() {
            continue;
        }
        let resolved = target_type_id
            .map(|ttid| resolve_global_underlying(types, ttid))
            .and_then(|utid| types.get((utid - 1) as usize))
            .is_some_and(|t| t.kind == "subroutine");
        types[idx].byte_size = Some(if resolved { 16 } else { 8 });
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum EightbyteClass {
    NoClass,
    Integer,
    Sse,
    Memory,
}

fn merge_eightbyte(a: EightbyteClass, b: EightbyteClass) -> EightbyteClass {
    if a == b {
        return a;
    }
    if a == EightbyteClass::NoClass {
        return b;
    }
    if b == EightbyteClass::NoClass {
        return a;
    }
    if a == EightbyteClass::Memory || b == EightbyteClass::Memory {
        return EightbyteClass::Memory;
    }
    if a == EightbyteClass::Integer || b == EightbyteClass::Integer {
        return EightbyteClass::Integer;
    }
    EightbyteClass::Sse
}

fn is_x87_or_128_float_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("long double")
        || lower.contains("float80")
        || lower.contains("float128")
        || lower.contains("complex")
}

fn is_float_primitive_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !is_x87_or_128_float_name(&lower) && (lower.contains("float") || lower.contains("double"))
}

type RawDirectInherit = (i64, Option<i64>, Option<i64>, bool);
type RawDirectInheritsMap = FnvHashMap<i64, Vec<RawDirectInherit>>;
type StructuralTypeKey = (&'static str, Option<i64>, Option<i64>, Option<i64>);
type StructuralTypeIdMap = FnvHashMap<StructuralTypeKey, i64>;

fn classify_type_bytes_into_eightbytes(
    tid: i64,
    base_offset: i64,
    types: &[TypeRow],
    raw_direct_members: &FnvHashMap<i64, Vec<RawMemberSpec>>,
    raw_direct_inherits: &RawDirectInheritsMap,
    eb: &mut [EightbyteClass; 2],
    depth: usize,
) -> bool {
    if depth > 16 || base_offset < 0 {
        return false;
    }
    let utid = resolve_global_underlying(types, tid);
    let Some(t) = types.get((utid - 1) as usize) else {
        return false;
    };
    let add_span =
        |start: i64, size: i64, cls: EightbyteClass, out: &mut [EightbyteClass; 2]| -> bool {
            if start < 0 || size <= 0 || start + size > 16 {
                return false;
            }
            if start < 8 {
                out[0] = merge_eightbyte(out[0], cls);
            }
            if start + size > 8 {
                out[1] = merge_eightbyte(out[1], cls);
            }
            true
        };

    match t.kind {
        "pointer" | "reference" | "rvalue_reference" => {
            if base_offset % 8 != 0 {
                return false;
            }
            add_span(base_offset, 8, EightbyteClass::Integer, eb)
        }
        "ptr_to_member" => {
            if base_offset % 8 != 0 {
                return false;
            }
            let sz = t.byte_size.unwrap_or(8);
            add_span(base_offset, sz, EightbyteClass::Integer, eb)
        }
        "enum" => {
            let sz = t.byte_size.unwrap_or(4).max(1);
            let align = sz.min(8);
            if align > 1 && base_offset % align != 0 {
                return false;
            }
            add_span(base_offset, sz, EightbyteClass::Integer, eb)
        }
        "primitive" => {
            if t.qualified_name == "decltype(nullptr)" {
                if base_offset % 8 != 0 {
                    return false;
                }
                return add_span(base_offset, 8, EightbyteClass::Integer, eb);
            }
            let sz = t.byte_size.unwrap_or(0);
            if sz <= 0 || t.qualified_name == "void" || is_x87_or_128_float_name(&t.qualified_name)
            {
                return false;
            }
            if is_float_primitive_name(&t.qualified_name) {
                if sz != 4 && sz != 8 {
                    return false;
                }
                if base_offset % sz != 0 {
                    return false;
                }
                return add_span(base_offset, sz, EightbyteClass::Sse, eb);
            }
            if sz > 16 {
                return false;
            }
            let align = sz.min(8);
            if align > 1 && base_offset % align != 0 {
                return false;
            }
            if sz == 16 {
                return add_span(base_offset, 8, EightbyteClass::Integer, eb)
                    && add_span(base_offset + 8, 8, EightbyteClass::Integer, eb);
            }
            add_span(base_offset, sz, EightbyteClass::Integer, eb)
        }
        "array" => {
            let Some(count) = t.array_count else {
                return false;
            };
            let Some(elem_tid) = t.target_type_id else {
                return false;
            };
            if count <= 0 || count > 16 {
                return false;
            }
            let elem_sz = type_byte_size_val(types, elem_tid);
            if elem_sz <= 0 || count.saturating_mul(elem_sz) > 16 {
                return false;
            }
            for idx in 0..count {
                if !classify_type_bytes_into_eightbytes(
                    elem_tid,
                    base_offset + idx * elem_sz,
                    types,
                    raw_direct_members,
                    raw_direct_inherits,
                    eb,
                    depth + 1,
                ) {
                    return false;
                }
            }
            true
        }
        "struct" | "class" | "union" => {
            if (depth == 0 && t.is_non_trivial_for_calls) || t.is_declaration {
                return false;
            }
            let Some(sz) = t.byte_size else {
                return false;
            };
            if sz <= 0 || sz > 16 || base_offset + sz > 16 {
                return false;
            }
            let has_members = raw_direct_members
                .get(&utid)
                .is_some_and(|mems| !mems.is_empty());
            let has_inherits = raw_direct_inherits
                .get(&utid)
                .is_some_and(|inhs| !inhs.is_empty());
            if t.is_stl_stub && !has_members && !has_inherits {
                return add_span(base_offset, sz, EightbyteClass::Integer, eb);
            }
            if let Some(inhs) = raw_direct_inherits.get(&utid) {
                for &(btid, boff, _, is_virt) in inhs {
                    if is_virt {
                        return false;
                    }
                    let Some(off) = boff else {
                        return false;
                    };
                    if !classify_type_bytes_into_eightbytes(
                        btid,
                        base_offset + off,
                        types,
                        raw_direct_members,
                        raw_direct_inherits,
                        eb,
                        depth + 1,
                    ) {
                        return false;
                    }
                }
            }
            if let Some(mems) = raw_direct_members.get(&utid) {
                for m in mems {
                    if m.bit_size.is_some() {
                        if !add_span(
                            base_offset + m.byte_offset,
                            m.byte_size.max(1),
                            EightbyteClass::Integer,
                            eb,
                        ) {
                            return false;
                        }
                        continue;
                    }
                    if !classify_type_bytes_into_eightbytes(
                        m.member_type_id,
                        base_offset + m.byte_offset,
                        types,
                        raw_direct_members,
                        raw_direct_inherits,
                        eb,
                        depth + 1,
                    ) {
                        return false;
                    }
                }
            }
            true
        }
        _ => false,
    }
}

fn type_byte_size_val(types: &[TypeRow], mut tid: i64) -> i64 {
    let mut mul: i64 = 1;
    for _ in 0..12 {
        let Some(t) = types.get((tid - 1) as usize) else {
            break;
        };
        if t.kind == "array" {
            mul = mul.saturating_mul(t.array_count.unwrap_or(1).max(1));
            if let Some(target) = t.target_type_id {
                tid = target;
                continue;
            }
        }
        if let Some(sz) = t.byte_size
            && sz > 0
        {
            return sz.saturating_mul(mul);
        }
        if let Some(target) = t.target_type_id {
            tid = target;
        } else {
            break;
        }
    }
    mul.max(1)
}

fn classify_sysv_abi_class(
    tid: i64,
    types: &[TypeRow],
    raw_direct_members: &FnvHashMap<i64, Vec<RawMemberSpec>>,
    raw_direct_inherits: &RawDirectInheritsMap,
) -> Option<String> {
    let utid = resolve_global_underlying(types, tid);
    let t = types.get((utid - 1) as usize)?;
    match t.kind {
        "void" | "subroutine" | "array" => None,
        "pointer" | "reference" | "rvalue_reference" | "enum" => Some("int".to_string()),
        "ptr_to_member" => match t.byte_size {
            Some(16) => Some("int,int".to_string()),
            Some(8) => Some("int".to_string()),
            _ => Some("memory".to_string()),
        },
        "primitive" => {
            if t.qualified_name == "void" || t.byte_size == Some(0) {
                None
            } else if is_x87_or_128_float_name(&t.qualified_name) {
                Some("memory".to_string())
            } else if is_float_primitive_name(&t.qualified_name) {
                match t.byte_size {
                    Some(4) | Some(8) => Some("sse".to_string()),
                    _ => Some("memory".to_string()),
                }
            } else {
                match t.byte_size {
                    Some(16) => Some("int,int".to_string()),
                    Some(sz) if (1..=8).contains(&sz) => Some("int".to_string()),
                    None => Some("int".to_string()),
                    _ => Some("memory".to_string()),
                }
            }
        }
        "struct" | "class" | "union" => {
            let Some(sz) = t.byte_size else {
                return Some("memory".to_string());
            };
            if sz <= 0 || sz > 16 || t.is_non_trivial_for_calls || t.is_declaration {
                return Some("memory".to_string());
            }
            let mut eb = [EightbyteClass::NoClass, EightbyteClass::NoClass];
            if !classify_type_bytes_into_eightbytes(
                utid,
                0,
                types,
                raw_direct_members,
                raw_direct_inherits,
                &mut eb,
                0,
            ) {
                return Some("memory".to_string());
            }
            if sz <= 8 {
                let label = match eb[0] {
                    EightbyteClass::Sse => "sse",
                    EightbyteClass::Integer => "int",
                    EightbyteClass::NoClass => {
                        if t.is_stl_stub {
                            "int"
                        } else {
                            "no_class"
                        }
                    }
                    EightbyteClass::Memory => "memory",
                };
                return Some(label.to_string());
            }
            let label = match (eb[0], eb[1]) {
                (EightbyteClass::NoClass, EightbyteClass::NoClass) => {
                    if t.is_stl_stub {
                        "int,int"
                    } else {
                        "no_class"
                    }
                }
                (EightbyteClass::Integer, EightbyteClass::Integer)
                | (EightbyteClass::NoClass, EightbyteClass::Integer)
                | (EightbyteClass::Integer, EightbyteClass::NoClass) => "int,int",
                (EightbyteClass::Sse, EightbyteClass::Sse) => "sse,sse",
                (EightbyteClass::Sse, EightbyteClass::Integer)
                | (EightbyteClass::Sse, EightbyteClass::NoClass) => "sse,int",
                (EightbyteClass::Integer, EightbyteClass::Sse)
                | (EightbyteClass::NoClass, EightbyteClass::Sse) => "int,sse",
                _ => "memory",
            };
            Some(label.to_string())
        }
        _ => None,
    }
}

pub fn extract_elf_dwarf(elf_bytes: &[u8]) -> Result<DwarfBatch, String> {
    let obj = object::File::parse(elf_bytes).map_err(|e| format!("Failed parsing ELF: {e}"))?;
    if !obj.is_64() {
        return Err("Target binary is not 64-bit ELF".to_string());
    }

    let eh_cfa = EhCfaIndex::from_elf(&obj);
    let vtable_index = build_elf_vtable_index(&obj);
    let endian = gimli::RunTimeEndian::Little;
    let load_sec =
        |id: gimli::SectionId| -> gimli::Result<gimli::EndianSlice<'_, gimli::RunTimeEndian>> {
            let bytes = obj
                .section_by_name(id.name())
                .and_then(|s| s.uncompressed_data().ok())
                .map(|c| match c {
                    std::borrow::Cow::Borrowed(b) => b,
                    std::borrow::Cow::Owned(_) => &[],
                })
                .unwrap_or(&[]);
            Ok(gimli::EndianSlice::new(bytes, endian))
        };
    let dwarf = gimli::Dwarf::load(load_sec).map_err(|e| format!("Failed loading DWARF: {e}"))?;

    let mut batch = DwarfBatch::default();

    // Global deduplication indexes
    // Named aggregates/enums/primitives/typedefs -> canonical type_id
    let mut named_type_ids: HashMap<&'static str, HashMap<String, i64>> = HashMap::new();
    // Structural modifier/pointer/array types: `(kind, target_type_id, array_count, containing_type_id)` -> canonical type_id
    let mut structural_type_ids: StructuralTypeIdMap = FnvHashMap::default();

    // Raw layout & vtable specs per canonical `type_id` (populated once when concrete definition is seen)
    let mut type_populated_def: FnvHashSet<i64> = FnvHashSet::default();
    let mut raw_pending_members: FnvHashMap<i64, Vec<PendingMemberSpec>> = FnvHashMap::default();
    let mut raw_direct_inherits: RawDirectInheritsMap = FnvHashMap::default();
    let mut raw_vtable_decls: FnvHashMap<i64, Vec<RawVtableDecl>> = FnvHashMap::default();
    let mut virtual_dtor_tids: FnvHashSet<i64> = FnvHashSet::default();

    // Ensure `void` exists as type_id 1
    batch.types.push(TypeRow {
        type_id: 1,
        kind: "primitive",
        qualified_name: "void".to_string(),
        byte_size: Some(0),
        target_type_id: None,
        array_count: None,
        containing_type_id: None,
        vtable_symbol: None,
        vtable_address: None,
        is_declaration: false,
        is_non_trivial_for_calls: false,
        is_stl_stub: false,
        is_referenced: true,
        abi_class: None,
    });
    named_type_ids
        .entry("primitive")
        .or_default()
        .insert("void".to_string(), 1);

    let mut next_unit_id: i64 = 1;
    let mut next_function_id: i64 = 1;
    let mut next_variable_id: i64 = 1;
    let mut next_inline_id: i64 = 1;

    // Linkage name -> concrete `function_id` and `(function_id, address)` for vtable binding
    let mut func_id_by_linkage: HashMap<String, i64> = HashMap::new();
    let mut func_id_by_address: FnvHashMap<i64, i64> = FnvHashMap::default();
    let mut pending_inline_linkages: Vec<(usize, String)> = Vec::new();
    let mut all_copy_ctor_candidates: Vec<CandidateCopyCtor> = Vec::new();
    let mut func_param0_info: FnvHashMap<i64, (i64, i64)> = FnvHashMap::default();
    let mut pending_globals_by_addr: HashMap<u64, PendingGlobal> = HashMap::new();
    let mut type_ztv_candidates: FnvHashMap<i64, usize> = FnvHashMap::default();

    let mut unit_headers = dwarf.units();
    while let Some(header) = unit_headers
        .next()
        .map_err(|e| format!("Failed reading CU header: {e}"))?
    {
        let unit_id = next_unit_id;
        next_unit_id += 1;
        let unit = dwarf
            .unit(header)
            .map_err(|e| format!("Failed parsing CU {unit_id}: {e}"))?;
        let uref = unit.unit_ref(&dwarf);

        let mut tree = uref
            .entries_tree(None)
            .map_err(|e| format!("Failed reading DIE tree in CU {unit_id}: {e}"))?;
        let root = tree
            .root()
            .map_err(|e| format!("Failed reading CU root in CU {unit_id}: {e}"))?;

        let mut cu_name = String::new();
        let mut comp_dir = String::new();
        let mut producer = String::new();
        let mut language: i64 = 0;

        for a in root.entry().attrs() {
            match a.name() {
                gimli::DW_AT_name => {
                    if let Ok(s) = uref.attr_string(a.value())
                        && let Ok(st) = s.to_string()
                    {
                        cu_name = st.to_string();
                    }
                }
                gimli::DW_AT_comp_dir => {
                    if let Ok(s) = uref.attr_string(a.value())
                        && let Ok(st) = s.to_string()
                    {
                        comp_dir = st.to_string();
                    }
                }
                gimli::DW_AT_producer => {
                    if let Ok(s) = uref.attr_string(a.value())
                        && let Ok(st) = s.to_string()
                    {
                        producer = st.to_string();
                    }
                }
                gimli::DW_AT_language => {
                    if let gimli::AttributeValue::Language(lang) = a.value() {
                        language = i64::from(lang.0);
                    }
                }
                _ => {}
            }
        }

        batch.units.push(UnitRow {
            unit_id,
            name: cu_name,
            comp_dir,
            producer,
            language,
        });

        let mut ns_stack = Vec::new();
        let mut cu_types: FnvHashMap<usize, CuType> = FnvHashMap::default();
        let mut cu_subprogs: FnvHashMap<usize, CuSubprog> = FnvHashMap::default();
        let mut cu_global_decls: FnvHashMap<usize, CuGlobalDecl> = FnvHashMap::default();
        let mut cu_globals: Vec<CuGlobalVar> = Vec::new();

        walk_cu_node(
            unit_id,
            &uref,
            root,
            &mut ns_stack,
            None,
            false,
            &eh_cfa,
            &mut cu_types,
            &mut cu_subprogs,
            &mut cu_global_decls,
            &mut cu_globals,
        );
        let cu_ctor_candidates = collect_copy_or_move_ctor_candidates(&cu_types, &cu_subprogs);

        // Map CU DIE offsets -> global canonical `type_id`
        let mut cu_to_global_type: FnvHashMap<usize, i64> =
            FnvHashMap::with_capacity_and_hasher(cu_types.len(), Default::default());

        let cu_type_offs: Vec<usize> = cu_types.keys().copied().collect();
        {
            let mut intern_ctx = InternCuTypeCtx {
                cu_types: &cu_types,
                cu_to_global: &mut cu_to_global_type,
                named_ids: &mut named_type_ids,
                structural_ids: &mut structural_type_ids,
                types_out: &mut batch.types,
            };
            for off in &cu_type_offs {
                intern_cu_type(&mut intern_ctx, *off, 0);
            }
        }

        // Exact Itanium mangled-key matching from direct member subprograms and static members
        if !vtable_index.ztv_by_mangled_key.is_empty() {
            for sp in cu_subprogs.values() {
                let Some(ln) = sp.linkage_name.as_deref() else {
                    continue;
                };
                let Some(cls_off) = sp.enclosing_type_off.or(sp.containing_type_off) else {
                    continue;
                };
                let Some(&tid) = cu_to_global_type.get(&cls_off) else {
                    continue;
                };
                if type_ztv_candidates.contains_key(&tid) {
                    continue;
                }
                let Some(ct) = cu_types.get(&cls_off) else {
                    continue;
                };
                if !matches!(ct.kind, "struct" | "class") {
                    continue;
                }
                let is_dtor = sp.name.as_deref().is_some_and(|n| n.starts_with('~'));
                let is_ctor = match (sp.name.as_deref(), ct.name.as_deref()) {
                    (Some(sn), Some(cn)) => strip_template_args(sn) == strip_template_args(cn),
                    _ => false,
                };
                if let Some(zidx) = match_member_linkage_to_ztv_idx(
                    ln,
                    sp.name.as_deref(),
                    is_dtor || is_ctor,
                    false,
                    &vtable_index.ztv_by_mangled_key,
                ) {
                    type_ztv_candidates.insert(tid, zidx);
                }
            }
            for (&off, ct) in &cu_types {
                if ct.static_member_linkages.is_empty() || !matches!(ct.kind, "struct" | "class") {
                    continue;
                }
                let Some(&tid) = cu_to_global_type.get(&off) else {
                    continue;
                };
                if type_ztv_candidates.contains_key(&tid) {
                    continue;
                }
                for (mname, mln) in &ct.static_member_linkages {
                    if let Some(zidx) = match_member_linkage_to_ztv_idx(
                        mln,
                        Some(mname.as_str()),
                        false,
                        true,
                        &vtable_index.ztv_by_mangled_key,
                    ) {
                        type_ztv_candidates.insert(tid, zidx);
                        break;
                    }
                }
            }
        }

        for (cls_off, has_concrete_def, ln) in cu_ctor_candidates {
            if let Some(&class_tid) = cu_to_global_type.get(&cls_off) {
                all_copy_ctor_candidates.push(CandidateCopyCtor {
                    class_tid,
                    has_concrete_def,
                    linkage_name: ln,
                });
            }
        }

        for g in cu_globals {
            let spec = g
                .specification_off
                .or(g.abstract_origin_off)
                .and_then(|o| cu_global_decls.get(&o));
            let qualified_name = if let Some(s) = spec {
                if g.specification_off.is_some()
                    || g.abstract_origin_off.is_some()
                    || g.name.is_none()
                {
                    s.qual_name.clone()
                } else {
                    g.qual_name
                }
            } else {
                g.qual_name
            };
            let type_off = g.type_off.or_else(|| spec.and_then(|s| s.type_off));
            let linkage_name = g
                .linkage_name
                .or_else(|| spec.and_then(|s| s.linkage_name.clone()));
            let is_static_member = g.is_static_member || spec.is_some_and(|s| s.is_static_member);
            let Some(addr) = g.addr.or_else(|| {
                linkage_name
                    .as_deref()
                    .and_then(|ln| vtable_index.data_sym_by_name.get(ln).copied())
            }) else {
                continue;
            };
            if addr == 0 {
                continue;
            }
            let type_id = type_off
                .and_then(|o| cu_to_global_type.get(&o).copied())
                .unwrap_or(1);
            if is_reference_global_type(&batch.types, type_id) {
                continue;
            }
            let candidate = PendingGlobal {
                unit_id,
                address: addr,
                linkage_name,
                qualified_name,
                type_id,
                is_static_member,
            };
            match pending_globals_by_addr.get_mut(&addr) {
                Some(existing) => {
                    if should_replace_global(existing, &candidate, &batch.types) {
                        *existing = candidate;
                    }
                }
                None => {
                    pending_globals_by_addr.insert(addr, candidate);
                }
            }
        }

        // Record members, inheritances, enumerators, and vtable declarations for newly defined types
        for (&off, ct) in &cu_types {
            let Some(&tid) = cu_to_global_type.get(&off) else {
                continue;
            };
            if ct.is_decl {
                continue;
            }
            if ct.has_virtual_dtor {
                virtual_dtor_tids.insert(tid);
            }
            if !type_populated_def.insert(tid) {
                continue;
            }
            if ct.kind == "enum" {
                for (ord, (ename, eval)) in ct.enumerators.iter().enumerate() {
                    batch.enumerators.push(EnumeratorRow {
                        enum_type_id: tid,
                        ordinal: ord as i64,
                        name: ename.clone(),
                        value: *eval,
                    });
                }
            } else if matches!(ct.kind, "struct" | "class" | "union") {
                let mut mspecs = Vec::new();
                for m in &ct.members {
                    if m.is_decl {
                        continue;
                    }
                    let mtid = m
                        .type_off
                        .and_then(|mo| cu_to_global_type.get(&mo).copied())
                        .unwrap_or(1);
                    mspecs.push(PendingMemberSpec {
                        name: m.name.clone(),
                        member_type_id: mtid,
                        byte_offset: m.byte_offset,
                        explicit_byte_size: m.byte_size,
                        data_bit_offset: m.data_bit_offset,
                        msb_bit_offset: m.bit_offset,
                        bit_size: m.bit_size,
                        is_artificial: m.is_artificial,
                    });
                }
                raw_pending_members.insert(tid, mspecs);

                let mut ispecs = Vec::new();
                for inh in &ct.inherits {
                    if let Some(bo) = inh.type_off
                        && let Some(&btid) = cu_to_global_type.get(&bo)
                    {
                        ispecs.push((
                            btid,
                            inh.byte_offset,
                            inh.vbase_vtable_offset,
                            inh.is_virtual,
                        ));
                    }
                }
                raw_direct_inherits.insert(tid, ispecs);

                if !ct.virtual_methods.is_empty() {
                    let vdecls = ct
                        .virtual_methods
                        .iter()
                        .map(|vm| {
                            let sp = cu_subprogs.get(&vm.subprog_off);
                            let return_type_id = sp
                                .and_then(|s| s.return_type_off)
                                .and_then(|ro| cu_to_global_type.get(&ro).copied());
                            let obj_ptr_off = sp.and_then(|s| s.object_pointer_off);
                            let mut has_obj_ptr = obj_ptr_off.is_some();
                            let mut params = Vec::new();
                            if let Some(s) = sp {
                                for (ord, p) in s.params.iter().enumerate() {
                                    if ord == 0
                                        && (p.is_artificial || p.name.as_deref() == Some("this"))
                                    {
                                        has_obj_ptr = true;
                                    }
                                    let is_object_pointer = obj_ptr_off == Some(p.die_off)
                                        || (ord == 0
                                            && has_obj_ptr
                                            && (p.is_artificial
                                                || p.name.as_deref() == Some("this")));
                                    let type_id = p
                                        .type_off
                                        .and_then(|po| cu_to_global_type.get(&po).copied())
                                        .unwrap_or(1);
                                    let name = p
                                        .name
                                        .clone()
                                        .or_else(|| is_object_pointer.then(|| "this".to_string()));
                                    params.push(RawDeclParam {
                                        name,
                                        type_id,
                                        is_artificial: p.is_artificial || is_object_pointer,
                                        is_object_pointer,
                                    });
                                }
                            }
                            RawVtableDecl {
                                declaring_class_tid: tid,
                                unit_id,
                                slot_index: vm.slot_index,
                                method_name: vm.name.clone(),
                                qualified_name: sp
                                    .map(|s| s.qual_name.clone())
                                    .unwrap_or_else(|| format!("{}::{}", ct.qual_name, vm.name)),
                                linkage_name: vm.linkage_name.clone(),
                                return_type_id,
                                virtuality: sp.map(|s| s.virtuality).unwrap_or(1),
                                is_pure_virtual: vm.is_pure_virtual,
                                is_inline: sp.is_some_and(|s| s.is_inline),
                                is_variadic: sp.is_some_and(|s| s.is_variadic),
                                has_object_pointer: has_obj_ptr,
                                decl_file: sp.and_then(|s| s.decl_file.clone()),
                                decl_line: sp.and_then(|s| s.decl_line),
                                params,
                            }
                        })
                        .collect();
                    raw_vtable_decls.insert(tid, vdecls);
                }
            }
        }

        // Process concrete functions in this CU (merging 2-hop `DW_AT_specification` and `DW_AT_abstract_origin`)
        let mut cu_subprog_to_func_id: FnvHashMap<usize, i64> = FnvHashMap::default();
        let mut emitted_concrete_subprogs: Vec<(usize, i64)> = Vec::new();
        let mut subprog_offs: Vec<usize> = cu_subprogs.keys().copied().collect();
        subprog_offs.sort_unstable();

        for &sp_off in &subprog_offs {
            let sp = &cu_subprogs[&sp_off];
            let Some(addr) = sp.low_pc else {
                continue;
            };
            if sp.is_decl {
                continue;
            }

            let spec1_off = sp.specification_off.or(sp.abstract_origin_off);
            let spec1 = spec1_off.and_then(|o| cu_subprogs.get(&o));
            let spec2_off = spec1.and_then(|s1| s1.specification_off.or(s1.abstract_origin_off));
            let spec2 = spec2_off.and_then(|o| cu_subprogs.get(&o));

            let linkage_name = sp
                .linkage_name
                .clone()
                .or_else(|| spec1.and_then(|s| s.linkage_name.clone()))
                .or_else(|| spec2.and_then(|s| s.linkage_name.clone()));

            if let Some(&existing_fid) = func_id_by_address.get(&addr) {
                cu_subprog_to_func_id.insert(sp_off, existing_fid);
                if let Some(o1) = spec1_off {
                    cu_subprog_to_func_id.entry(o1).or_insert(existing_fid);
                }
                if let Some(o2) = spec2_off {
                    cu_subprog_to_func_id.entry(o2).or_insert(existing_fid);
                }
                if let Some(ln) = &linkage_name {
                    func_id_by_linkage.entry(ln.clone()).or_insert(existing_fid);
                }
                continue;
            }

            let qual_name = spec2
                .map(|s| s.qual_name.clone())
                .or_else(|| {
                    spec1
                        .filter(|_s| {
                            sp.specification_off.is_some()
                                || sp.abstract_origin_off.is_some()
                                || sp.name.is_none()
                        })
                        .map(|s| s.qual_name.clone())
                })
                .unwrap_or_else(|| sp.qual_name.clone());
            let containing_off = sp
                .containing_type_off
                .or_else(|| spec1.and_then(|s| s.containing_type_off))
                .or_else(|| spec2.and_then(|s| s.containing_type_off));
            let containing_type_id =
                containing_off.and_then(|co| cu_to_global_type.get(&co).copied());
            let ret_off = sp
                .return_type_off
                .or_else(|| spec1.and_then(|s| s.return_type_off))
                .or_else(|| spec2.and_then(|s| s.return_type_off));
            let return_type_id = ret_off.and_then(|ro| cu_to_global_type.get(&ro).copied());
            let vtable_slot_index = if is_destructor_leaf(&qual_name) {
                None
            } else {
                sp.vtable_slot_index
                    .or_else(|| spec1.and_then(|s| s.vtable_slot_index))
                    .or_else(|| spec2.and_then(|s| s.vtable_slot_index))
            };
            let virtuality = if sp.virtuality != 0 {
                sp.virtuality
            } else if let Some(s1) = spec1
                && s1.virtuality != 0
            {
                s1.virtuality
            } else {
                spec2.map(|s| s.virtuality).unwrap_or(0)
            };
            let is_variadic = sp.is_variadic
                || spec1.is_some_and(|s| s.is_variadic)
                || spec2.is_some_and(|s| s.is_variadic);
            let obj_ptr_off = sp
                .object_pointer_off
                .or_else(|| spec1.and_then(|s| s.object_pointer_off))
                .or_else(|| spec2.and_then(|s| s.object_pointer_off));

            let aligned_params = align_concrete_params(
                sp,
                spec1,
                spec2,
                obj_ptr_off,
                &cu_to_global_type,
                &batch.types,
            );

            let fid = next_function_id;
            next_function_id += 1;
            cu_subprog_to_func_id.insert(sp_off, fid);
            if let Some(o1) = spec1_off {
                cu_subprog_to_func_id.entry(o1).or_insert(fid);
            }
            if let Some(o2) = spec2_off {
                cu_subprog_to_func_id.entry(o2).or_insert(fid);
            }
            if let Some(ln) = &linkage_name {
                func_id_by_linkage.entry(ln.clone()).or_insert(fid);
            }
            func_id_by_address.insert(addr, fid);
            emitted_concrete_subprogs.push((sp_off, fid));

            let mut resolved_has_obj_ptr = obj_ptr_off.is_some();
            for (ord, ap) in aligned_params.iter().enumerate() {
                let pname = ap
                    .concrete
                    .and_then(|p| p.name.clone())
                    .or_else(|| ap.mid.and_then(|p| p.name.clone()))
                    .or_else(|| ap.decl.and_then(|p| p.name.clone()));
                let ptype_off = ap
                    .concrete
                    .and_then(|p| p.type_off)
                    .or_else(|| ap.mid.and_then(|p| p.type_off))
                    .or_else(|| ap.decl.and_then(|p| p.type_off));
                let part = ap.concrete.is_some_and(|p| p.is_artificial)
                    || ap.mid.is_some_and(|p| p.is_artificial)
                    || ap.decl.is_some_and(|p| p.is_artificial);
                if ord == 0
                    && containing_type_id.is_some()
                    && (part || pname.as_deref() == Some("this"))
                {
                    resolved_has_obj_ptr = true;
                }
                let ptid = ptype_off
                    .and_then(|po| cu_to_global_type.get(&po).copied())
                    .unwrap_or(1);
                let matches_obj_ptr_die = obj_ptr_off.is_some_and(|op| {
                    ap.concrete
                        .is_some_and(|p| p.die_off == op || p.abstract_origin_off == Some(op))
                        || ap
                            .mid
                            .is_some_and(|p| p.die_off == op || p.abstract_origin_off == Some(op))
                        || ap.decl.is_some_and(|p| p.die_off == op)
                });
                let is_obj_ptr = matches_obj_ptr_die
                    || (ord == 0
                        && resolved_has_obj_ptr
                        && (part || pname.as_deref() == Some("this")));
                // Prologue-spilled parameters (`stack_offset < 8`) are not incoming ABI stack arguments;
                // demote them to `none` so the backend binds their incoming register instead.
                let (p_storage_kind, p_dwarf_reg, p_reg_name, p_stack_offset) = if let Some(cp) =
                    ap.concrete
                {
                    if cp.storage_kind == "stack" && cp.stack_offset.is_some_and(|off| off < 8) {
                        ("none", cp.dwarf_reg, cp.reg_name.clone(), None)
                    } else {
                        (
                            cp.storage_kind,
                            cp.dwarf_reg,
                            cp.reg_name.clone(),
                            cp.stack_offset,
                        )
                    }
                } else {
                    ("none", None, None, None)
                };
                batch.parameters.push(ParameterRow {
                    function_id: fid,
                    ordinal: ord as i64,
                    name: pname,
                    type_id: ptid,
                    is_artificial: part || is_obj_ptr,
                    is_object_pointer: is_obj_ptr,
                    storage_kind: p_storage_kind,
                    dwarf_reg: p_dwarf_reg,
                    reg_name: p_reg_name,
                    stack_offset: p_stack_offset,
                });
            }

            if let Some(first_param) = aligned_params.first()
                && let Some(cp) = first_param.concrete
                && let Some(reg) = cp.dwarf_reg
            {
                let p0_type_id = cp
                    .type_off
                    .or_else(|| first_param.mid.and_then(|p| p.type_off))
                    .or_else(|| first_param.decl.and_then(|p| p.type_off))
                    .and_then(|po| cu_to_global_type.get(&po).copied())
                    .unwrap_or(1);
                func_param0_info.insert(fid, (reg, p0_type_id));
            }

            let param0_in_rsi = aligned_params
                .first()
                .and_then(|a| a.concrete)
                .and_then(|p| p.dwarf_reg)
                == Some(4);

            batch.functions.push(FunctionRow {
                function_id: fid,
                unit_id,
                address: Some(addr),
                byte_size: sp.byte_size,
                linkage_name,
                qualified_name: qual_name,
                containing_type_id,
                return_type_id,
                vtable_slot_index,
                virtuality,
                is_inline: sp.is_inline
                    || spec1.is_some_and(|s| s.is_inline)
                    || spec2.is_some_and(|s| s.is_inline),
                is_declaration: false,
                is_variadic,
                has_object_pointer: resolved_has_obj_ptr,
                is_sret: param0_in_rsi,
                decl_file: sp
                    .decl_file
                    .clone()
                    .or_else(|| spec1.and_then(|s| s.decl_file.clone()))
                    .or_else(|| spec2.and_then(|s| s.decl_file.clone())),
                decl_line: sp
                    .decl_line
                    .or_else(|| spec1.and_then(|s| s.decl_line))
                    .or_else(|| spec2.and_then(|s| s.decl_line)),
            });

            for vr in &sp.variables {
                let vtid = vr
                    .type_off
                    .and_then(|vo| cu_to_global_type.get(&vo).copied())
                    .unwrap_or(1);
                let vid = next_variable_id;
                next_variable_id += 1;
                batch.variables.push(VariableRow {
                    variable_id: vid,
                    function_id: fid,
                    name: vr.name.clone(),
                    type_id: vtid,
                    range_index: vr.range_index,
                    start_address: vr.start_address,
                    end_address: vr.end_address,
                    first_use_offset: (vr.start_address - addr).max(0),
                    storage_kind: vr.storage_kind,
                    reg_name: vr.reg_name.clone(),
                    stack_offset: vr.stack_offset,
                    const_value: vr.const_value,
                });
            }
        }

        // Second subprogram pass inside CU to resolve `dwarf_inlines` for newly emitted concrete functions
        for &(sp_off, caller_fid) in &emitted_concrete_subprogs {
            let sp = &cu_subprogs[&sp_off];
            if sp.inlines.is_empty() {
                continue;
            }
            for inl in &sp.inlines {
                let (callee_fid, callee_name, callee_linkage) = inl
                    .abstract_origin
                    .and_then(|ao| {
                        let s1 = cu_subprogs.get(&ao)?;
                        let s2_off = s1.specification_off.or(s1.abstract_origin_off);
                        let s2 = s2_off.and_then(|o| cu_subprogs.get(&o));
                        let cfid = cu_subprog_to_func_id.get(&ao).copied().or_else(|| {
                            s2_off.and_then(|o| cu_subprog_to_func_id.get(&o).copied())
                        });
                        let cname = s2
                            .map(|spec| spec.qual_name.clone())
                            .unwrap_or_else(|| s1.qual_name.clone());
                        let clink = s1
                            .linkage_name
                            .clone()
                            .or_else(|| s2.and_then(|spec| spec.linkage_name.clone()));
                        Some((cfid, cname, clink))
                    })
                    .unwrap_or_else(|| {
                        (
                            None,
                            inl.callee_name
                                .clone()
                                .unwrap_or_else(|| "<inlined>".to_string()),
                            None,
                        )
                    });

                let iid = next_inline_id;
                next_inline_id += 1;
                let inl_idx = batch.inlines.len();
                if callee_fid.is_none()
                    && let Some(ln) = callee_linkage
                {
                    pending_inline_linkages.push((inl_idx, ln));
                }
                batch.inlines.push(InlineRow {
                    inline_id: iid,
                    caller_function_id: caller_fid,
                    callee_function_id: callee_fid,
                    callee_name,
                    start_address: inl.start_address,
                    end_address: inl.end_address,
                    call_file: inl.call_file.clone(),
                    call_line: inl.call_line,
                });
            }
        }
    }

    for (inl_idx, ln) in pending_inline_linkages {
        if batch.inlines[inl_idx].callee_function_id.is_none() {
            batch.inlines[inl_idx].callee_function_id = func_id_by_linkage.get(&ln).copied();
        }
    }

    resolve_ptr_to_member_sizes(&mut batch.types);

    // Resolve concrete member byte sizes and propagate `is_non_trivial_for_calls` across the global type graph

    let type_byte_size = |types: &[TypeRow], tid: i64| -> i64 { type_byte_size_val(types, tid) };

    let mut sorted_globals: Vec<PendingGlobal> = pending_globals_by_addr.into_values().collect();
    sorted_globals.sort_unstable_by_key(|g| g.address);
    for (idx, mut g) in sorted_globals.into_iter().enumerate() {
        if g.type_id != 1 {
            g.type_id = resolve_unbounded_array_global_type(
                &mut batch.types,
                &mut structural_type_ids,
                &vtable_index,
                g.address,
                g.linkage_name.as_deref(),
                g.type_id,
            );
        }
        let byte_size = if g.type_id == 1 {
            None
        } else {
            Some(type_byte_size(&batch.types, g.type_id))
        };
        batch.globals.push(GlobalRow {
            global_id: (idx as i64) + 1,
            unit_id: g.unit_id,
            address: g.address as i64,
            linkage_name: g.linkage_name,
            qualified_name: g.qualified_name,
            type_id: g.type_id,
            byte_size,
            is_static_member: g.is_static_member,
        });
    }

    let mut raw_direct_members: FnvHashMap<i64, Vec<RawMemberSpec>> =
        FnvHashMap::with_capacity_and_hasher(raw_pending_members.len(), Default::default());
    for (tid, pvec) in raw_pending_members {
        let mut resolved = Vec::with_capacity(pvec.len());
        for m in pvec {
            let resolved_storage_size = m
                .explicit_byte_size
                .filter(|&s| s > 0)
                .unwrap_or_else(|| type_byte_size(&batch.types, m.member_type_id));
            resolved.push(resolve_member_spec(m, resolved_storage_size));
        }
        raw_direct_members.insert(tid, resolved);
    }

    apply_verified_copy_or_move_ctors(
        &mut batch.types,
        &all_copy_ctor_candidates,
        &vtable_index.ctor_sym_names,
        &func_id_by_linkage,
    );

    // Fixed-point propagation of `is_non_trivial_for_calls` across bases and members
    for _ in 0..6 {
        let mut changed = false;
        for tid in 1..=(batch.types.len() as i64) {
            let idx = (tid - 1) as usize;
            if batch.types[idx].is_non_trivial_for_calls
                || !matches!(batch.types[idx].kind, "struct" | "class" | "union")
            {
                continue;
            }
            let base_nt = raw_direct_inherits.get(&tid).is_some_and(|inhs| {
                inhs.iter().any(|&(btid, _, _, is_virt)| {
                    is_virt || {
                        let u = resolve_global_underlying(&batch.types, btid);
                        batch
                            .types
                            .get((u - 1) as usize)
                            .is_some_and(|t| t.is_non_trivial_for_calls)
                    }
                })
            });
            let mem_nt = raw_direct_members.get(&tid).is_some_and(|mems| {
                mems.iter().any(|m| {
                    let u = resolve_global_underlying(&batch.types, m.member_type_id);
                    batch
                        .types
                        .get((u - 1) as usize)
                        .is_some_and(|t| t.is_non_trivial_for_calls)
                })
            });
            if base_nt || mem_nt {
                batch.types[idx].is_non_trivial_for_calls = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Apply empirical `RDI`/`RSI` return witnesses AFTER upward base/member propagation so
    // `<= 16B` wrappers (e.g. `std::tuple<...>` inheriting from `_Tuple_impl`) keep their
    // binary-proven trivial return ABI instead of being re-marked non-trivial by base classes.
    apply_empirical_rdi_rsi_triviality(&mut batch.types, &batch.functions, &func_param0_info);

    for tid in 1..=(batch.types.len() as i64) {
        let abi =
            classify_sysv_abi_class(tid, &batch.types, &raw_direct_members, &raw_direct_inherits);
        batch.types[(tid - 1) as usize].abi_class = abi;
    }

    // Finalize `dwarf_functions.is_sret` using both `param[0] == RSI` and return type `is_non_trivial_for_calls`
    for f in &mut batch.functions {
        if let Some(rt_id) = f.return_type_id
            && let u_rt = resolve_global_underlying(&batch.types, rt_id)
            && let Some(rt) = batch.types.get((u_rt - 1) as usize)
            && matches!(rt.kind, "struct" | "class" | "union")
        {
            if func_param0_info
                .get(&f.function_id)
                .is_some_and(|&(reg, _)| reg == 5)
                && rt.byte_size.unwrap_or(0) <= 16
            {
                f.is_sret = false;
            } else if compute_return_is_sret(&batch.types, f.return_type_id) {
                f.is_sret = true;
            }
        } else {
            f.is_sret = false;
        }
    }
    propagate_sret_to_adjusting_thunks(
        &mut batch.functions,
        &func_id_by_linkage,
        &func_param0_info,
    );

    // Pass 3: Resolve pre-flattened struct layouts and synthesize `<Class>_vtbl` entries
    let mut next_member_id: i64 = 1;
    let mut next_inherit_id: i64 = 1;

    let mut all_struct_tids: Vec<i64> = raw_direct_members
        .keys()
        .chain(raw_direct_inherits.keys())
        .copied()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    all_struct_tids.sort_unstable();

    for tid in all_struct_tids {
        let idx = (tid - 1) as usize;
        let is_union = batch.types[idx].kind == "union";
        let parent_size = batch.types[idx].byte_size.unwrap_or(0);
        let d_members = raw_direct_members.get(&tid).cloned().unwrap_or_default();
        let d_inh_raw = raw_direct_inherits.get(&tid).cloned().unwrap_or_default();

        let mut d_inherits = Vec::with_capacity(d_inh_raw.len());
        for (btid, boff, vboff, is_virt) in d_inh_raw {
            let u_base = resolve_global_underlying(&batch.types, btid);
            let bsize = batch
                .types
                .get((u_base - 1) as usize)
                .and_then(|t| t.byte_size)
                .unwrap_or(1);
            let mut base_seen = FnvHashSet::default();
            let bmems = collect_non_virtual_base_members(
                u_base,
                &batch.types,
                &raw_direct_members,
                &raw_direct_inherits,
                &mut base_seen,
            );
            let mut visiting = FnvHashSet::default();
            let b_empty = is_recursively_empty_base(
                u_base,
                &batch.types,
                &raw_direct_members,
                &raw_direct_inherits,
                &mut visiting,
            );
            d_inherits.push(RawInheritSpec {
                base_type_id: u_base,
                base_byte_size: bsize,
                base_is_empty: b_empty,
                byte_offset: boff,
                vbase_vtable_offset: vboff,
                is_virtual: is_virt,
                base_members: bmems,
            });
        }

        let (m_rows, i_rows) = resolve_struct_layout(
            tid,
            is_union,
            parent_size,
            &d_members,
            &d_inherits,
            &mut next_member_id,
            &mut next_inherit_id,
        );
        batch.members.extend(m_rows);
        batch.inheritances.extend(i_rows);
    }

    // Synthesize `dwarf_vtable_entries` (inheriting primary base vtable slots + `_ZTV` D1Ev/D0Ev)
    let resolve_class_vtable_slots = |tid: i64,
                                      raw_vtable_decls: &FnvHashMap<i64, Vec<RawVtableDecl>>,
                                      raw_direct_inherits: &RawDirectInheritsMap,
                                      types: &[TypeRow]|
     -> Vec<RawVtableDecl> {
        let mut chain = Vec::new();
        let mut cur = Some(tid);
        for _ in 0..16 {
            let Some(c) = cur else { break };
            chain.push(c);
            let primary_base = raw_direct_inherits.get(&c).and_then(|inhs| {
                inhs.iter()
                    .find(|&&(_, boff, _, is_virt)| !is_virt && boff == Some(0))
                    .map(|&(btid, _, _, _)| resolve_global_underlying(types, btid))
            });
            if primary_base.is_some_and(|pb| !chain.contains(&pb)) {
                cur = primary_base;
            } else {
                break;
            }
        }
        chain.reverse();
        let mut slots: HashMap<i64, RawVtableDecl> = HashMap::new();
        for c in chain {
            if let Some(decls) = raw_vtable_decls.get(&c) {
                for decl in decls {
                    slots.insert(decl.slot_index, decl.clone());
                }
            }
        }
        let mut out: Vec<_> = slots.into_values().collect();
        out.sort_by_key(|d| d.slot_index);
        out
    };

    let ztv_by_tid = assign_canonical_vtables(
        &mut batch.types,
        &batch.functions,
        &raw_vtable_decls,
        &raw_direct_members,
        &raw_direct_inherits,
        &func_id_by_address,
        &func_id_by_linkage,
        &vtable_index,
        type_ztv_candidates,
    );

    let has_primary_vtable_decl = |tid: i64| -> bool {
        let mut cur = Some(tid);
        let mut seen: [i64; 16] = [0; 16];
        let mut depth = 0usize;
        while let Some(c) = cur {
            if depth >= 16 || seen[..depth].contains(&c) {
                break;
            }
            if raw_vtable_decls.contains_key(&c) {
                return true;
            }
            seen[depth] = c;
            depth += 1;
            cur = raw_direct_inherits.get(&c).and_then(|inhs| {
                inhs.iter()
                    .find(|&&(_, boff, _, is_virt)| !is_virt && boff == Some(0))
                    .map(|&(btid, _, _, _)| resolve_global_underlying(&batch.types, btid))
            });
        }
        false
    };

    let has_primary_virtual_dtor = |tid: i64| -> bool {
        let mut cur = Some(tid);
        let mut seen: [i64; 16] = [0; 16];
        let mut depth = 0usize;
        while let Some(c) = cur {
            if depth >= 16 || seen[..depth].contains(&c) {
                break;
            }
            if virtual_dtor_tids.contains(&c) {
                return true;
            }
            seen[depth] = c;
            depth += 1;
            cur = raw_direct_inherits.get(&c).and_then(|inhs| {
                inhs.iter()
                    .find(|&&(_, boff, _, is_virt)| !is_virt && boff == Some(0))
                    .map(|&(btid, _, _, _)| resolve_global_underlying(&batch.types, btid))
            });
        }
        false
    };

    let mut primary_children: FnvHashMap<i64, Vec<i64>> = FnvHashMap::default();
    for (&dtid, inhs) in &raw_direct_inherits {
        if let Some(pbtid) = inhs
            .iter()
            .find(|&&(_, boff, _, is_virt)| !is_virt && boff == Some(0))
            .map(|&(btid, _, _, _)| resolve_global_underlying(&batch.types, btid))
            && pbtid != dtid
        {
            primary_children.entry(pbtid).or_default().push(dtid);
        }
    }
    for ch in primary_children.values_mut() {
        ch.sort_unstable();
        ch.dedup();
    }

    let mut poly_tids: Vec<i64> = (1..=(batch.types.len() as i64))
        .filter(|&tid| {
            let t = &batch.types[(tid - 1) as usize];
            t.vtable_address.is_some()
                || (matches!(t.kind, "struct" | "class")
                    && (has_primary_vtable_decl(tid) || has_primary_virtual_dtor(tid)))
        })
        .collect();
    poly_tids.sort_unstable();

    let mut decl_func_id_by_slot: FnvHashMap<(i64, i64), i64> = FnvHashMap::default();
    for tid in poly_tids {
        let ztv_info = ztv_by_tid.get(&tid).copied();
        let decl_slots =
            resolve_class_vtable_slots(tid, &raw_vtable_decls, &raw_direct_inherits, &batch.types);
        let inferred_dtor_slots = if ztv_info.is_none() && has_primary_virtual_dtor(tid) {
            infer_no_ztv_dtor_slots(
                tid,
                &decl_slots,
                &batch.types,
                &raw_direct_inherits,
                &primary_children,
                &ztv_by_tid,
                &vtable_index,
            )
        } else {
            None
        };

        let rows = build_primary_vtable_entries(
            tid,
            ztv_info,
            inferred_dtor_slots,
            decl_slots,
            &vtable_index,
            &func_id_by_linkage,
            &func_id_by_address,
            &mut decl_func_id_by_slot,
            &mut next_function_id,
            &batch.types,
            &mut batch.functions,
            &mut batch.parameters,
        );
        batch.vtable_entries.extend(rows);

        if let Some(z) = ztv_info {
            for sec in &z.secondary_vtables {
                for (slot_idx, &target_va) in sec.slot_targets.iter().enumerate() {
                    batch.secondary_vtables.push(SecondaryVtableRow {
                        class_type_id: tid,
                        vtable_address: sec.vtable_address as i64,
                        offset_to_top: sec.offset_to_top,
                        slot_index: slot_idx as i64,
                        target_address: target_va as i64,
                    });
                }
            }
        }
    }

    // Mark transitive `is_referenced` on `dwarf_types`
    let mut adj: HashMap<i64, Vec<i64>> = HashMap::new();
    for m in &batch.members {
        if !m.is_layout_conflict {
            adj.entry(m.parent_type_id)
                .or_default()
                .push(m.member_type_id);
        }
    }
    for i in &batch.inheritances {
        if !i.is_virtual && !i.is_empty_base && !i.has_tail_padding_overlap {
            adj.entry(i.derived_type_id)
                .or_default()
                .push(i.base_type_id);
        }
    }

    let mut queue: VecDeque<i64> = VecDeque::new();
    let enqueue = |tid: i64, types: &mut [TypeRow], q: &mut VecDeque<i64>| {
        if tid >= 1 && (tid as usize) <= types.len() && !types[(tid - 1) as usize].is_referenced {
            types[(tid - 1) as usize].is_referenced = true;
            q.push_back(tid);
        }
    };

    for f in &batch.functions {
        if let Some(rt) = f.return_type_id {
            enqueue(rt, &mut batch.types, &mut queue);
        }
        if let Some(ct) = f.containing_type_id {
            enqueue(ct, &mut batch.types, &mut queue);
        }
    }
    for p in &batch.parameters {
        enqueue(p.type_id, &mut batch.types, &mut queue);
    }
    for v in &batch.vtable_entries {
        enqueue(v.class_type_id, &mut batch.types, &mut queue);
    }
    for sv in &batch.secondary_vtables {
        enqueue(sv.class_type_id, &mut batch.types, &mut queue);
    }
    for var in &batch.variables {
        enqueue(var.type_id, &mut batch.types, &mut queue);
    }
    for g in &batch.globals {
        enqueue(g.type_id, &mut batch.types, &mut queue);
    }

    while let Some(tid) = queue.pop_front() {
        let idx = (tid - 1) as usize;
        if let Some(target) = batch.types[idx].target_type_id {
            enqueue(target, &mut batch.types, &mut queue);
        }
        if let Some(cont) = batch.types[idx].containing_type_id {
            enqueue(cont, &mut batch.types, &mut queue);
        }
        if !batch.types[idx].is_stl_stub
            && let Some(children) = adj.get(&tid)
        {
            for &child in children {
                enqueue(child, &mut batch.types, &mut queue);
            }
        }
    }

    Ok(batch)
}

/// Resolve a pending DWARF member into a normalized `RawMemberSpec`.
///
/// Clang 3.4.2 emits `DW_AT_bit_offset = -bit_size` (negative) and `DW_AT_bit_size = size * 8`
/// on non-bitfield members with incomplete types or `decltype(nullptr)`; those are treated as
/// normal non-bitfield members at their raw `byte_offset`.
fn resolve_member_spec(m: PendingMemberSpec, resolved_storage_size: i64) -> RawMemberSpec {
    if let Some(bs) = m.bit_size {
        let is_real_bitfield =
            bs <= 64 && (m.data_bit_offset.is_some() || m.msb_bit_offset.is_none_or(|bo| bo >= 0));
        if is_real_bitfield {
            let (norm_byte_off, norm_lsb_bit, span_bytes) = normalize_bitfield_location(
                m.byte_offset,
                resolved_storage_size,
                m.data_bit_offset,
                m.msb_bit_offset,
                bs,
            );
            return RawMemberSpec {
                name: m.name,
                member_type_id: m.member_type_id,
                byte_offset: norm_byte_off,
                byte_size: span_bytes,
                bit_offset: Some(norm_lsb_bit),
                bit_size: Some(bs),
                is_artificial: m.is_artificial,
            };
        }
        let byte_size = if bs > 0 && bs % 8 == 0 {
            resolved_storage_size.max(bs / 8)
        } else {
            resolved_storage_size
        };
        return RawMemberSpec {
            name: m.name,
            member_type_id: m.member_type_id,
            byte_offset: m.byte_offset,
            byte_size,
            bit_offset: None,
            bit_size: None,
            is_artificial: m.is_artificial,
        };
    }
    RawMemberSpec {
        name: m.name,
        member_type_id: m.member_type_id,
        byte_offset: m.byte_offset,
        byte_size: resolved_storage_size,
        bit_offset: None,
        bit_size: None,
        is_artificial: m.is_artificial,
    }
}

/// Normalize a DWARF v4 bitfield (`DW_AT_data_bit_offset` or `DW_AT_bit_offset`)
/// into canonical little-endian `(byte_offset, lsb_bit_offset [0..7], span_bytes)`.
fn normalize_bitfield_location(
    raw_byte_offset: i64,
    storage_byte_size: i64,
    data_bit_offset: Option<i64>,
    msb_bit_offset: Option<i64>,
    bit_size: i64,
) -> (i64, i64, i64) {
    if bit_size <= 0 {
        return (raw_byte_offset, 0, 1);
    }
    let total_bit = if let Some(dbo) = data_bit_offset {
        dbo
    } else if let Some(bo) = msb_bit_offset {
        raw_byte_offset * 8 + (storage_byte_size.max(1) * 8 - bo - bit_size)
    } else {
        raw_byte_offset * 8
    };
    let norm_byte_off = total_bit.div_euclid(8);
    let norm_lsb_bit = total_bit.rem_euclid(8);
    let span_bytes = ((norm_lsb_bit + bit_size + 7) / 8).max(1);
    (norm_byte_off, norm_lsb_bit, span_bytes)
}

fn resolve_global_underlying(types: &[TypeRow], mut tid: i64) -> i64 {
    for _ in 0..12 {
        let Some(t) = types.get((tid - 1) as usize) else {
            break;
        };
        if matches!(t.kind, "typedef" | "const" | "volatile")
            && let Some(target) = t.target_type_id
        {
            tid = target;
        } else {
            break;
        }
    }
    tid
}

fn strip_adjusting_thunk_prefix(linkage: &str) -> Option<String> {
    if let Some(rest) = linkage.strip_prefix("_ZTh") {
        let (_, target) = rest.split_once('_')?;
        if !target.is_empty() {
            return Some(format!("_Z{target}"));
        }
        return None;
    }
    if let Some(rest) = linkage.strip_prefix("_ZTv") {
        let (_, after_first) = rest.split_once('_')?;
        let (_, target) = after_first.split_once('_')?;
        if !target.is_empty() {
            return Some(format!("_Z{target}"));
        }
    }
    None
}

fn propagate_sret_to_adjusting_thunks(
    functions: &mut [FunctionRow],
    func_id_by_linkage: &HashMap<String, i64>,
    func_param0_info: &FnvHashMap<i64, (i64, i64)>,
) {
    let target_sret_info: Vec<(bool, Option<i64>)> = functions
        .iter()
        .map(|f| (f.is_sret, f.return_type_id))
        .collect();
    for f in functions.iter_mut() {
        let Some(ref linkage) = f.linkage_name else {
            continue;
        };
        if !linkage.starts_with("_ZTh") && !linkage.starts_with("_ZTv") {
            continue;
        }
        if let Some(target_linkage) = strip_adjusting_thunk_prefix(linkage)
            && let Some(&target_fid) = func_id_by_linkage.get(&target_linkage)
            && let Some(&(target_is_sret, target_ret_tid)) =
                target_sret_info.get((target_fid - 1) as usize)
        {
            if target_is_sret {
                f.is_sret = true;
                if f.return_type_id.is_none() {
                    f.return_type_id = target_ret_tid;
                }
            }
            continue;
        }
        if f.has_object_pointer
            && func_param0_info
                .get(&f.function_id)
                .is_some_and(|&(reg, _)| reg == 4)
        {
            f.is_sret = true;
        }
    }
}

fn compute_return_is_sret(types: &[TypeRow], return_type_id: Option<i64>) -> bool {
    let Some(rt_id) = return_type_id else {
        return false;
    };
    let u_rt = resolve_global_underlying(types, rt_id);
    let Some(rt) = types.get((u_rt - 1) as usize) else {
        return false;
    };
    matches!(rt.kind, "struct" | "class" | "union")
        && (rt.is_non_trivial_for_calls || rt.byte_size.unwrap_or(0) > 16)
}

fn get_or_insert_decl_function(
    decl: &RawVtableDecl,
    decl_func_id_by_slot: &mut FnvHashMap<(i64, i64), i64>,
    next_function_id: &mut i64,
    types: &[TypeRow],
    functions: &mut Vec<FunctionRow>,
    parameters: &mut Vec<ParameterRow>,
) -> i64 {
    let key = (decl.declaring_class_tid, decl.slot_index);
    if let Some(&existing_fid) = decl_func_id_by_slot.get(&key) {
        return existing_fid;
    }
    let fid = *next_function_id;
    *next_function_id += 1;
    decl_func_id_by_slot.insert(key, fid);

    for (ord, p) in decl.params.iter().enumerate() {
        parameters.push(ParameterRow {
            function_id: fid,
            ordinal: ord as i64,
            name: p.name.clone(),
            type_id: p.type_id,
            is_artificial: p.is_artificial,
            is_object_pointer: p.is_object_pointer,
            storage_kind: "none",
            dwarf_reg: None,
            reg_name: None,
            stack_offset: None,
        });
    }
    functions.push(FunctionRow {
        function_id: fid,
        unit_id: decl.unit_id,
        address: None,
        byte_size: None,
        linkage_name: decl.linkage_name.clone(),
        qualified_name: decl.qualified_name.clone(),
        containing_type_id: Some(decl.declaring_class_tid),
        return_type_id: decl.return_type_id,
        vtable_slot_index: Some(decl.slot_index),
        virtuality: decl.virtuality,
        is_inline: decl.is_inline,
        is_declaration: true,
        is_variadic: decl.is_variadic,
        has_object_pointer: decl.has_object_pointer,
        is_sret: compute_return_is_sret(types, decl.return_type_id),
        decl_file: decl.decl_file.clone(),
        decl_line: decl.decl_line,
    });
    fid
}

fn collect_non_virtual_base_members(
    tid: i64,
    types: &[TypeRow],
    raw_direct_members: &FnvHashMap<i64, Vec<RawMemberSpec>>,
    raw_direct_inherits: &RawDirectInheritsMap,
    visiting: &mut FnvHashSet<i64>,
) -> Vec<RawMemberSpec> {
    let u = resolve_global_underlying(types, tid);
    if !visiting.insert(u) {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(inhs) = raw_direct_inherits.get(&u) {
        for &(btid, boff, _, is_virt) in inhs {
            if is_virt {
                continue;
            }
            let base_off = boff.unwrap_or(0);
            for mut bm in collect_non_virtual_base_members(
                btid,
                types,
                raw_direct_members,
                raw_direct_inherits,
                visiting,
            ) {
                bm.byte_offset += base_off;
                out.push(bm);
            }
        }
    }
    if let Some(mems) = raw_direct_members.get(&u) {
        out.extend(mems.iter().cloned());
    }
    visiting.remove(&u);
    out
}

fn is_recursively_empty_base(
    tid: i64,
    types: &[TypeRow],
    raw_direct_members: &FnvHashMap<i64, Vec<RawMemberSpec>>,
    raw_direct_inherits: &RawDirectInheritsMap,
    visiting: &mut FnvHashSet<i64>,
) -> bool {
    let u = resolve_global_underlying(types, tid);
    if !visiting.insert(u) {
        return false;
    }
    let result = (|| {
        let Some(t) = types.get((u - 1) as usize) else {
            return false;
        };
        if t.is_declaration || t.byte_size != Some(1) {
            return false;
        }
        if raw_direct_members.get(&u).is_some_and(|m| !m.is_empty()) {
            return false;
        }
        if let Some(inhs) = raw_direct_inherits.get(&u) {
            for &(btid, _, _, is_virt) in inhs {
                if is_virt {
                    return false;
                }
                if !is_recursively_empty_base(
                    btid,
                    types,
                    raw_direct_members,
                    raw_direct_inherits,
                    visiting,
                ) {
                    return false;
                }
            }
        }
        true
    })();
    visiting.remove(&u);
    result
}

fn cpp_qualified_leaf(qname: &str) -> &str {
    let bytes = qname.as_bytes();
    let mut angle: usize = 0;
    let mut paren: usize = 0;
    let mut last_sep_end: usize = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => angle += 1,
            b'>' => angle = angle.saturating_sub(1),
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b':' if angle == 0
                && paren == 0
                && i + 1 < bytes.len()
                && bytes[i + 1] == b':' =>
            {
                i += 2;
                last_sep_end = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    &qname[last_sep_end..]
}

fn match_member_linkage_to_ztv_idx(
    linkage_name: &str,
    member_name: Option<&str>,
    is_ctor_or_dtor: bool,
    is_static_var: bool,
    ztv_by_mangled_key: &HashMap<String, usize>,
) -> Option<usize> {
    let base = linkage_name.split('@').next().unwrap_or(linkage_name);
    let unwrapped_owned;
    let sym = if base.starts_with("_ZTh") || base.starts_with("_ZTv") {
        unwrapped_owned = strip_adjusting_thunk_prefix(base)?;
        unwrapped_owned.as_str()
    } else {
        base
    };

    if is_static_var {
        let mname = member_name?;
        let rest = sym.strip_prefix("_ZN")?;
        let suffix = format!("{}{mname}E", mname.len());
        let prefix = rest.strip_suffix(&suffix)?;
        return ztv_by_mangled_key.get(prefix).copied();
    }

    let rest = sym
        .strip_prefix("_ZNKV")
        .or_else(|| sym.strip_prefix("_ZNK"))
        .or_else(|| sym.strip_prefix("_ZNV"))
        .or_else(|| sym.strip_prefix("_ZN"))?;

    if is_ctor_or_dtor {
        for marker in ["D1E", "D0E", "D2E", "C1E", "C2E", "C3E"] {
            for (pos, _) in rest.rmatch_indices(marker) {
                if let Some(&zidx) = ztv_by_mangled_key.get(&rest[..pos]) {
                    return Some(zidx);
                }
            }
        }
        return None;
    }

    let raw_name = member_name?;
    let ident = strip_template_args(raw_name);
    if ident.is_empty()
        || ident.starts_with("operator")
        || ident.starts_with('~')
        || !ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    for term in ['E', 'I'] {
        let needle = format!("{}{ident}{term}", ident.len());
        for (pos, _) in rest.rmatch_indices(&needle) {
            if let Some(&zidx) = ztv_by_mangled_key.get(&rest[..pos]) {
                return Some(zidx);
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn assign_canonical_vtables<'a>(
    types: &mut [TypeRow],
    functions: &[FunctionRow],
    raw_vtable_decls: &FnvHashMap<i64, Vec<RawVtableDecl>>,
    raw_direct_members: &FnvHashMap<i64, Vec<RawMemberSpec>>,
    raw_direct_inherits: &RawDirectInheritsMap,
    func_id_by_address: &FnvHashMap<i64, i64>,
    func_id_by_linkage: &HashMap<String, i64>,
    vtable_index: &'a ElfVtableIndex,
    mut type_ztv_candidates: FnvHashMap<i64, usize>,
) -> FnvHashMap<i64, &'a ZtvSymbolInfo> {
    if !vtable_index.ztv_by_mangled_key.is_empty() {
        for f in functions {
            let (Some(raw_ctid), Some(ln)) = (f.containing_type_id, f.linkage_name.as_deref())
            else {
                continue;
            };
            let tid = resolve_global_underlying(types, raw_ctid);
            if type_ztv_candidates.contains_key(&tid) {
                continue;
            }
            let Some(t) = types.get((tid - 1) as usize) else {
                continue;
            };
            if !matches!(t.kind, "struct" | "class") {
                continue;
            }
            let fn_leaf = cpp_qualified_leaf(&f.qualified_name);
            let cls_leaf = cpp_qualified_leaf(&t.qualified_name);
            let is_ctor_or_dtor = fn_leaf.starts_with('~')
                || strip_template_args(fn_leaf) == strip_template_args(cls_leaf);
            if let Some(zidx) = match_member_linkage_to_ztv_idx(
                ln,
                Some(fn_leaf),
                is_ctor_or_dtor,
                false,
                &vtable_index.ztv_by_mangled_key,
            ) {
                type_ztv_candidates.insert(tid, zidx);
            }
        }

        for (&raw_tid, decls) in raw_vtable_decls {
            let tid = resolve_global_underlying(types, raw_tid);
            if type_ztv_candidates.contains_key(&tid) {
                continue;
            }
            let Some(t) = types.get((tid - 1) as usize) else {
                continue;
            };
            if !matches!(t.kind, "struct" | "class") {
                continue;
            }
            for decl in decls {
                let Some(ln) = decl.linkage_name.as_deref() else {
                    continue;
                };
                let is_dtor = decl.method_name.starts_with('~');
                if let Some(zidx) = match_member_linkage_to_ztv_idx(
                    ln,
                    Some(decl.method_name.as_str()),
                    is_dtor,
                    false,
                    &vtable_index.ztv_by_mangled_key,
                ) {
                    type_ztv_candidates.insert(tid, zidx);
                    break;
                }
            }
        }
    }

    for t in types.iter() {
        if !matches!(t.kind, "struct" | "class") || type_ztv_candidates.contains_key(&t.type_id) {
            continue;
        }
        if let Some(&zidx) = vtable_index.ztv_by_class.get(&t.qualified_name) {
            type_ztv_candidates.insert(t.type_id, zidx);
        }
    }

    // Fallback for unclaimed `_ZTV*` symbols (such as function-local `_ZTVZ...` classes or
    // classes lacking `DW_AT_linkage_name` on member DIEs): match via unique (`ztv_freq == 1`)
    // concrete virtual destructor slots, or—when no unique destructor exists—unique virtual
    // method slots whose owning class leaf matches the Itanium `{len}{cls_leaf}` key in `_ZTV*`
    // (preventing a derived vtable from binding to an inherited abstract base class).
    let mut claimed_ztv = vec![false; vtable_index.ztvs.len()];
    for &zidx in type_ztv_candidates.values() {
        if let Some(slot) = claimed_ztv.get_mut(zidx) {
            *slot = true;
        }
    }
    if claimed_ztv.iter().any(|&c| !c) {
        let mut ztv_freq: FnvHashMap<u64, u32> = FnvHashMap::default();
        for z in &vtable_index.ztvs {
            let mut seen_va: FnvHashSet<u64> = FnvHashSet::default();
            for &va in &z.slot_targets {
                if va != 0 && !vtable_index.pure_virtual_addrs.contains(&va) && seen_va.insert(va) {
                    *ztv_freq.entry(va).or_insert(0) += 1;
                }
            }
            for sec in &z.secondary_vtables {
                for &va in &sec.slot_targets {
                    if va != 0
                        && !vtable_index.pure_virtual_addrs.contains(&va)
                        && seen_va.insert(va)
                    {
                        *ztv_freq.entry(va).or_insert(0) += 1;
                    }
                }
            }
        }

        let mut fallback_by_tid: FnvHashMap<i64, Vec<usize>> = FnvHashMap::default();
        for (zidx, z) in vtable_index.ztvs.iter().enumerate() {
            if claimed_ztv[zidx] {
                continue;
            }
            let mut dtor_tids: FnvHashSet<i64> = FnvHashSet::default();
            let mut method_tids: FnvHashSet<i64> = FnvHashSet::default();
            let all_slots = z.slot_targets.iter().copied().chain(
                z.secondary_vtables
                    .iter()
                    .flat_map(|s| s.slot_targets.iter().copied()),
            );
            for va in all_slots {
                if ztv_freq.get(&va).copied() != Some(1) {
                    continue;
                }
                let fid = func_id_by_address.get(&(va as i64)).copied().or_else(|| {
                    vtable_index
                        .func_sym_by_addr
                        .get(&va)
                        .and_then(|s| strip_adjusting_thunk_prefix(s))
                        .and_then(|base| func_id_by_linkage.get(&base).copied())
                });
                let Some(f) = fid.and_then(|id| functions.get((id - 1) as usize)) else {
                    continue;
                };
                let Some(raw_ctid) = f.containing_type_id else {
                    continue;
                };
                let tid = resolve_global_underlying(types, raw_ctid);
                if type_ztv_candidates.contains_key(&tid) {
                    continue;
                }
                let Some(t) = types.get((tid - 1) as usize) else {
                    continue;
                };
                if !matches!(t.kind, "struct" | "class") {
                    continue;
                }
                if cpp_qualified_leaf(&f.qualified_name).starts_with('~') {
                    dtor_tids.insert(tid);
                } else {
                    let cls_leaf = strip_template_args(cpp_qualified_leaf(&t.qualified_name));
                    if !cls_leaf.is_empty()
                        && z.symbol_name
                            .contains(&format!("{}{cls_leaf}", cls_leaf.len()))
                    {
                        method_tids.insert(tid);
                    }
                }
            }
            let matched_tid = if dtor_tids.len() == 1 {
                dtor_tids.iter().next().copied()
            } else if dtor_tids.is_empty() && method_tids.len() == 1 {
                method_tids.iter().next().copied()
            } else {
                None
            };
            if let Some(tid) = matched_tid {
                fallback_by_tid.entry(tid).or_default().push(zidx);
            }
        }
        for (tid, zidxs) in fallback_by_tid {
            if zidxs.len() == 1 {
                type_ztv_candidates.insert(tid, zidxs[0]);
            }
        }
    }

    // Strict 1:1 canonical binding: each `ztv_idx` (`vtable_address`) binds to at most one
    // canonical `TypeRow`, preventing cross-CU template spelling duplicates (`> >` vs `>>`).
    let mut tids_by_ztv: FnvHashMap<usize, Vec<i64>> = FnvHashMap::default();
    for (tid, zidx) in type_ztv_candidates {
        if types
            .get((tid - 1) as usize)
            .is_some_and(|t| matches!(t.kind, "struct" | "class"))
        {
            tids_by_ztv.entry(zidx).or_default().push(tid);
        }
    }

    let mut ztv_by_tid: FnvHashMap<i64, &'a ZtvSymbolInfo> =
        FnvHashMap::with_capacity_and_hasher(tids_by_ztv.len(), Default::default());
    for (zidx, tids) in tids_by_ztv {
        let Some(z) = vtable_index.ztvs.get(zidx) else {
            continue;
        };
        let Some(winner_tid) = tids.into_iter().max_by_key(|&tid| {
            let t = &types[(tid - 1) as usize];
            (
                !t.is_declaration,
                raw_vtable_decls.contains_key(&tid),
                raw_direct_members.contains_key(&tid) || raw_direct_inherits.contains_key(&tid),
                std::cmp::Reverse(tid),
            )
        }) else {
            continue;
        };
        let t = &mut types[(winner_tid - 1) as usize];
        t.vtable_symbol = Some(z.symbol_name.clone());
        t.vtable_address = Some(z.vtable_address as i64);
        ztv_by_tid.insert(winner_tid, z);
    }

    ztv_by_tid
}

fn is_destructor_leaf(name: &str) -> bool {
    name.rsplit("::")
        .next()
        .is_some_and(|leaf| leaf.starts_with('~'))
}

fn is_itanium_deleting_dtor_sym(sym: &str) -> bool {
    if !sym.starts_with("_Z") {
        return false;
    }
    if sym.ends_with("D0Ev") {
        return true;
    }
    if let Some(rest) = sym.rsplit("D0E_").next()
        && rest.len() < sym.len()
        && let Some(digits) = rest.strip_suffix('v')
    {
        return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn is_itanium_dtor_sym(sym: &str) -> bool {
    if !sym.starts_with("_Z") {
        return false;
    }
    for tag in ["D0Ev", "D1Ev", "D2Ev"] {
        if sym.ends_with(tag) {
            return true;
        }
    }
    for tag in ["D0E_", "D1E_", "D2E_"] {
        if let Some(rest) = sym.rsplit(tag).next()
            && rest.len() < sym.len()
            && let Some(digits) = rest.strip_suffix('v')
            && !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn ztv_dtor_slot_pair(
    z: &ZtvSymbolInfo,
    vtable_index: &ElfVtableIndex,
) -> Option<(i64, i64)> {
    for idx in 0..z.slot_targets.len().saturating_sub(1) {
        let a0 = z.slot_targets[idx];
        let a1 = z.slot_targets[idx + 1];
        if a0 == 0 || a1 == 0 {
            continue;
        }
        let Some(s0) = vtable_index.func_sym_by_addr.get(&a0) else {
            continue;
        };
        let Some(s1) = vtable_index.func_sym_by_addr.get(&a1) else {
            continue;
        };
        if is_itanium_dtor_sym(s0)
            && !is_itanium_deleting_dtor_sym(s0)
            && is_itanium_deleting_dtor_sym(s1)
        {
            return Some((idx as i64, (idx + 1) as i64));
        }
    }
    None
}

/// Infer the `(complete, deleting)` virtual destructor slot pair for an abstract/no-`_ZTV` class
/// that declares or primary-inherits a virtual destructor.
///
/// Channel 1: exact ELF `_ZTV` proof from a primary-base ancestor or unanimous primary-derived
/// descendant (guaranteed slot-identical by the Itanium C++ ABI).
/// Channel 2: exact Itanium 2-slot gap / empty-vtable `(0, 1)` / contiguous tail `(max + 1, max + 2)`
/// fallback when no primary ancestor or descendant carries a `_ZTV`.
fn infer_no_ztv_dtor_slots(
    tid: i64,
    decl_slots: &[RawVtableDecl],
    types: &[TypeRow],
    raw_direct_inherits: &RawDirectInheritsMap,
    primary_children: &FnvHashMap<i64, Vec<i64>>,
    ztv_by_tid: &FnvHashMap<i64, &ZtvSymbolInfo>,
    vtable_index: &ElfVtableIndex,
) -> Option<(i64, i64)> {
    let occupied: FnvHashSet<i64> = decl_slots.iter().map(|d| d.slot_index).collect();

    // Channel 1a: primary-base ancestor with `_ZTV`
    let mut cur = raw_direct_inherits.get(&tid).and_then(|inhs| {
        inhs.iter()
            .find(|&&(_, boff, _, is_virt)| !is_virt && boff == Some(0))
            .map(|&(btid, _, _, _)| resolve_global_underlying(types, btid))
    });
    let mut anc_seen: [i64; 16] = [0; 16];
    let mut depth = 0usize;
    while let Some(anc) = cur {
        if anc == tid || depth >= 16 || anc_seen[..depth].contains(&anc) {
            break;
        }
        if let Some(anc_z) = ztv_by_tid.get(&anc)
            && let Some((s0, s1)) = ztv_dtor_slot_pair(anc_z, vtable_index)
            && !occupied.contains(&s0)
            && !occupied.contains(&s1)
        {
            return Some((s0, s1));
        }
        anc_seen[depth] = anc;
        depth += 1;
        cur = raw_direct_inherits.get(&anc).and_then(|inhs| {
            inhs.iter()
                .find(|&&(_, boff, _, is_virt)| !is_virt && boff == Some(0))
                .map(|&(btid, _, _, _)| resolve_global_underlying(types, btid))
        });
    }

    // Channel 1b: primary-derived descendants with `_ZTV`
    let mut queue: VecDeque<i64> = VecDeque::new();
    let mut seen: FnvHashSet<i64> = FnvHashSet::default();
    seen.insert(tid);
    if let Some(children) = primary_children.get(&tid) {
        for &ch in children {
            if seen.insert(ch) {
                queue.push_back(ch);
            }
        }
    }
    let mut agreed_pair: Option<(i64, i64)> = None;
    let mut saw_desc_ztv_dtor = false;
    let mut disagreed = false;
    while let Some(desc) = queue.pop_front() {
        if let Some(desc_z) = ztv_by_tid.get(&desc)
            && let Some(pair) = ztv_dtor_slot_pair(desc_z, vtable_index)
        {
            saw_desc_ztv_dtor = true;
            match agreed_pair {
                None => agreed_pair = Some(pair),
                Some(prev) if prev == pair => {}
                Some(_) => {
                    disagreed = true;
                    break;
                }
            }
        }
        if let Some(children) = primary_children.get(&desc) {
            for &ch in children {
                if seen.insert(ch) {
                    queue.push_back(ch);
                }
            }
        }
    }
    if saw_desc_ztv_dtor {
        if !disagreed
            && let Some((s0, s1)) = agreed_pair
            && !occupied.contains(&s0)
            && !occupied.contains(&s1)
        {
            return Some((s0, s1));
        }
        return None;
    }

    // Channel 2: no `_ZTV` in primary chain — deduce from exact Itanium slot geometry
    if occupied.is_empty() {
        return Some((0, 1));
    }
    let max_slot = *occupied.iter().max()?;
    if max_slot < 0 {
        return None;
    }
    let mut empty_runs: Vec<(i64, i64)> = Vec::new();
    let mut run_start: Option<i64> = None;
    for s in 0..=max_slot {
        if !occupied.contains(&s) {
            if run_start.is_none() {
                run_start = Some(s);
            }
        } else if let Some(st) = run_start.take() {
            empty_runs.push((st, s - st));
        }
    }
    if let Some(st) = run_start {
        empty_runs.push((st, max_slot + 1 - st));
    }
    if empty_runs.is_empty() {
        return Some((max_slot + 1, max_slot + 2));
    }
    if empty_runs.len() == 1 && empty_runs[0].1 == 2 {
        let h = empty_runs[0].0;
        return Some((h, h + 1));
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn build_primary_vtable_entries(
    tid: i64,
    ztv_info: Option<&ZtvSymbolInfo>,
    inferred_dtor_slots: Option<(i64, i64)>,
    decl_slots: Vec<RawVtableDecl>,
    vtable_index: &ElfVtableIndex,
    func_id_by_linkage: &HashMap<String, i64>,
    func_id_by_address: &FnvHashMap<i64, i64>,
    decl_func_id_by_slot: &mut FnvHashMap<(i64, i64), i64>,
    next_function_id: &mut i64,
    types: &[TypeRow],
    functions: &mut Vec<FunctionRow>,
    parameters: &mut Vec<ParameterRow>,
) -> Vec<VtableEntryRow> {
    let mut slot_map: HashMap<i64, VtableEntryRow> = HashMap::new();
    for decl in decl_slots {
        let slot_idx = decl.slot_index;
        let target_addr = ztv_info
            .and_then(|z| z.slot_targets.get(slot_idx as usize).copied())
            .filter(|&a| a != 0);
        let is_pure = decl.is_pure_virtual
            || target_addr.is_some_and(|a| vtable_index.pure_virtual_addrs.contains(&a));
        let target_sym = target_addr.and_then(|a| vtable_index.func_sym_by_addr.get(&a).cloned());
        let resolved_linkage = if is_pure {
            decl.linkage_name.clone()
        } else {
            decl.linkage_name.clone().or(target_sym)
        };
        let fid = resolved_linkage
            .as_ref()
            .and_then(|l| func_id_by_linkage.get(l).copied())
            .or_else(|| target_addr.and_then(|a| func_id_by_address.get(&(a as i64)).copied()))
            .or_else(|| {
                Some(get_or_insert_decl_function(
                    &decl,
                    decl_func_id_by_slot,
                    next_function_id,
                    types,
                    functions,
                    parameters,
                ))
            });

        slot_map.insert(
            slot_idx,
            VtableEntryRow {
                class_type_id: tid,
                slot_index: slot_idx,
                method_name: decl.method_name,
                linkage_name: resolved_linkage,
                function_id: fid,
                target_address: target_addr.map(|a| a as i64),
                is_pure_virtual: is_pure,
            },
        );
    }

    if let Some(z) = ztv_info {
        for (slot_idx, &target_va) in z.slot_targets.iter().enumerate() {
            let s = slot_idx as i64;
            if slot_map.contains_key(&s) || target_va == 0 {
                continue;
            }
            let sym = vtable_index.func_sym_by_addr.get(&target_va).cloned();
            let is_pure = vtable_index.pure_virtual_addrs.contains(&target_va);
            let fid = sym
                .as_ref()
                .and_then(|l| func_id_by_linkage.get(l).copied())
                .or_else(|| func_id_by_address.get(&(target_va as i64)).copied());
            let mut mname = fid
                .and_then(|id| functions.get((id - 1) as usize))
                .map(|f| f.qualified_name.clone())
                .or_else(|| sym.clone())
                .unwrap_or_else(|| format!("vfunc_slot_{s}"));
            if sym.as_deref().is_some_and(is_itanium_deleting_dtor_sym)
                && !mname.ends_with("_deleting")
            {
                mname.push_str("_deleting");
            }
            slot_map.insert(
                s,
                VtableEntryRow {
                    class_type_id: tid,
                    slot_index: s,
                    method_name: mname,
                    linkage_name: sym,
                    function_id: fid,
                    target_address: Some(target_va as i64),
                    is_pure_virtual: is_pure,
                },
            );
        }
    } else if let Some((s0, s1)) = inferred_dtor_slots {
        let class_qname = &types[(tid - 1) as usize].qualified_name;
        let leaf = cpp_qualified_leaf(class_qname);
        let dtor_base = leaf.split('<').next().unwrap_or(leaf);
        for (slot_idx, suffix) in [(s0, ""), (s1, "_deleting")] {
            if slot_map.contains_key(&slot_idx) {
                continue;
            }
            slot_map.insert(
                slot_idx,
                VtableEntryRow {
                    class_type_id: tid,
                    slot_index: slot_idx,
                    method_name: format!("{class_qname}::~{dtor_base}{suffix}"),
                    linkage_name: None,
                    function_id: None,
                    target_address: None,
                    is_pure_virtual: false,
                },
            );
        }
    }

    let mut rows: Vec<_> = slot_map.into_values().collect();
    rows.sort_by_key(|r| r.slot_index);
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_type(
        type_id: i64,
        kind: &'static str,
        qualified_name: &str,
        byte_size: Option<i64>,
        target_type_id: Option<i64>,
        is_declaration: bool,
    ) -> TypeRow {
        TypeRow {
            type_id,
            kind,
            qualified_name: qualified_name.to_string(),
            byte_size,
            target_type_id,
            array_count: None,
            containing_type_id: None,
            vtable_symbol: None,
            vtable_address: None,
            is_declaration,
            is_non_trivial_for_calls: false,
            is_stl_stub: false,
            is_referenced: false,
            abi_class: None,
        }
    }

    fn make_member(
        name: &str,
        member_type_id: i64,
        byte_offset: i64,
        byte_size: i64,
    ) -> RawMemberSpec {
        RawMemberSpec {
            name: name.to_string(),
            member_type_id,
            byte_offset,
            byte_size,
            bit_offset: None,
            bit_size: None,
            is_artificial: false,
        }
    }

    #[test]
    fn test_multi_level_empty_base_chain_and_ebo_layout() {
        // 1: void* (primitive), 2: CA_STD::ALLOCATOR_BASE (1B empty),
        // 3: CA_STD::ALLOCATOR<int> : ALLOCATOR_BASE (1B empty),
        // 4: typedef AllocAlias -> ALLOCATOR<int>,
        // 5: CA::EMPTY_BASE_OPTIMISATION<int*, ALLOCATOR<int>> : AllocAlias (8B, m_member at 0)
        let types = vec![
            make_type(1, "pointer", "void*", Some(8), None, false),
            make_type(2, "class", "CA_STD::ALLOCATOR_BASE", Some(1), None, false),
            make_type(3, "class", "CA_STD::ALLOCATOR<int>", Some(1), None, false),
            make_type(4, "typedef", "AllocAlias", None, Some(3), false),
            make_type(
                5,
                "class",
                "CA::EMPTY_BASE_OPTIMISATION",
                Some(8),
                None,
                false,
            ),
        ];
        let raw_direct_members: FnvHashMap<i64, Vec<RawMemberSpec>> = FnvHashMap::default();
        let mut raw_direct_inherits: RawDirectInheritsMap = FnvHashMap::default();
        raw_direct_inherits.insert(3, vec![(2, Some(0), None, false)]);

        let mut visiting = FnvHashSet::default();
        assert!(is_recursively_empty_base(
            4,
            &types,
            &raw_direct_members,
            &raw_direct_inherits,
            &mut visiting,
        ));
        assert!(visiting.is_empty());

        let u_base = resolve_global_underlying(&types, 4);
        let mut visiting_ebo = FnvHashSet::default();
        let b_empty = is_recursively_empty_base(
            u_base,
            &types,
            &raw_direct_members,
            &raw_direct_inherits,
            &mut visiting_ebo,
        );
        let d_members = vec![make_member("m_member", 1, 0, 8)];
        let d_inherits = vec![RawInheritSpec {
            base_type_id: u_base,
            base_byte_size: 1,
            base_is_empty: b_empty,
            byte_offset: Some(0),
            vbase_vtable_offset: None,
            is_virtual: false,
            base_members: Vec::new(),
        }];

        let mut next_m = 1;
        let mut next_i = 1;
        let (members, inh_rows) = resolve_struct_layout(
            5,
            false,
            8,
            &d_members,
            &d_inherits,
            &mut next_m,
            &mut next_i,
        );
        assert!(inh_rows[0].is_empty_base);
        assert_eq!(members.len(), 1);
        assert!(!members[0].is_layout_conflict);
    }

    #[test]
    fn test_recursively_empty_base_negative_cases() {
        // 1: empty base, 2: decl-only 1B, 3: 8B empty, 4: direct member 1B,
        // 5: inherits from 4 (ancestor has member), 6: virtual base 1B, 7: unsized
        let types = vec![
            make_type(1, "class", "EmptyLeaf", Some(1), None, false),
            make_type(2, "class", "DeclOnly", Some(1), None, true),
            make_type(3, "class", "EightBytes", Some(8), None, false),
            make_type(4, "class", "HasMember", Some(1), None, false),
            make_type(5, "class", "DerivedFromMember", Some(1), None, false),
            make_type(6, "class", "HasVirtualBase", Some(1), None, false),
            make_type(7, "class", "Unsized", None, None, false),
        ];
        let mut raw_direct_members: FnvHashMap<i64, Vec<RawMemberSpec>> = FnvHashMap::default();
        raw_direct_members.insert(4, vec![make_member("m_flag", 1, 0, 1)]);

        let mut raw_direct_inherits: RawDirectInheritsMap = FnvHashMap::default();
        raw_direct_inherits.insert(5, vec![(4, Some(0), None, false)]);
        raw_direct_inherits.insert(6, vec![(1, None, Some(-24), true)]);

        for tid in [2, 3, 4, 5, 6, 7] {
            let mut visiting = FnvHashSet::default();
            assert!(
                !is_recursively_empty_base(
                    tid,
                    &types,
                    &raw_direct_members,
                    &raw_direct_inherits,
                    &mut visiting,
                ),
                "expected tid {tid} not to be recursively empty"
            );
        }
    }

    #[test]
    fn test_recursively_empty_base_diamond_and_cycle() {
        // Diamond: 4 (D) -> 2 (B), 3 (C); 2 -> 1 (A), 3 -> 1 (A)
        // Cycle: 5 (X) -> 6 (Y); 6 -> 5 (X)
        let types = vec![
            make_type(1, "class", "A", Some(1), None, false),
            make_type(2, "class", "B", Some(1), None, false),
            make_type(3, "class", "C", Some(1), None, false),
            make_type(4, "class", "D", Some(1), None, false),
            make_type(5, "class", "X", Some(1), None, false),
            make_type(6, "class", "Y", Some(1), None, false),
        ];
        let raw_direct_members: FnvHashMap<i64, Vec<RawMemberSpec>> = FnvHashMap::default();
        let mut raw_direct_inherits: RawDirectInheritsMap = FnvHashMap::default();
        raw_direct_inherits.insert(2, vec![(1, Some(0), None, false)]);
        raw_direct_inherits.insert(3, vec![(1, Some(0), None, false)]);
        raw_direct_inherits.insert(
            4,
            vec![(2, Some(0), None, false), (3, Some(0), None, false)],
        );
        raw_direct_inherits.insert(5, vec![(6, Some(0), None, false)]);
        raw_direct_inherits.insert(6, vec![(5, Some(0), None, false)]);

        let mut visiting = FnvHashSet::default();
        assert!(is_recursively_empty_base(
            4,
            &types,
            &raw_direct_members,
            &raw_direct_inherits,
            &mut visiting,
        ));
        assert!(visiting.is_empty());

        let mut visiting_cycle = FnvHashSet::default();
        assert!(!is_recursively_empty_base(
            5,
            &types,
            &raw_direct_members,
            &raw_direct_inherits,
            &mut visiting_cycle,
        ));
        assert!(visiting_cycle.is_empty());
    }

    #[test]
    fn test_collect_non_virtual_base_members_multi_level_tail_padding() {
        // Grandparent (1): field_a@0 (4B)
        // Parent (2) : Grandparent@0 (8B, 4B tail padding)
        // Child (3) : Parent@0 + field_b@4 (1B)
        let types = vec![
            make_type(1, "struct", "Grandparent", Some(4), None, false),
            make_type(2, "struct", "Parent", Some(8), None, false),
            make_type(3, "struct", "Child", Some(8), None, false),
            make_type(4, "primitive", "int", Some(4), None, false),
            make_type(5, "primitive", "char", Some(1), None, false),
        ];
        let mut raw_direct_members: FnvHashMap<i64, Vec<RawMemberSpec>> = FnvHashMap::default();
        raw_direct_members.insert(1, vec![make_member("field_a", 4, 0, 4)]);
        let mut raw_direct_inherits: RawDirectInheritsMap = FnvHashMap::default();
        raw_direct_inherits.insert(2, vec![(1, Some(0), None, false)]);

        let mut visiting = FnvHashSet::default();
        let bmems = collect_non_virtual_base_members(
            2,
            &types,
            &raw_direct_members,
            &raw_direct_inherits,
            &mut visiting,
        );
        assert_eq!(bmems.len(), 1);
        assert_eq!(bmems[0].name, "field_a");
        assert_eq!(bmems[0].byte_offset, 0);

        let d_members = vec![make_member("field_b", 5, 4, 1)];
        let d_inherits = vec![RawInheritSpec {
            base_type_id: 2,
            base_byte_size: 8,
            base_is_empty: false,
            byte_offset: Some(0),
            vbase_vtable_offset: None,
            is_virtual: false,
            base_members: bmems,
        }];
        let mut next_m = 1;
        let mut next_i = 1;
        let (members, inh_rows) = resolve_struct_layout(
            3,
            false,
            8,
            &d_members,
            &d_inherits,
            &mut next_m,
            &mut next_i,
        );
        assert!(inh_rows[0].has_tail_padding_overlap);
        assert_eq!(members.len(), 2);
        assert!(!members[0].is_layout_conflict);
        assert!(!members[1].is_layout_conflict);
    }

    #[test]
    fn test_eh_cfa_index_lookup_and_frame_base_normalization() {
        let idx = EhCfaIndex {
            entries: vec![FuncCfaInfo {
                start: 0x1000,
                end: 0x1100,
                rsp_cfa: Some(256),
                rbp_cfa: Some(16),
            }],
        };
        assert_eq!(idx.lookup(0x1000), (256, 16));
        assert_eq!(idx.lookup(0x10ff), (256, 16));
        assert_eq!(idx.lookup(0x1100), (8, 16));
        // Clang DW_AT_frame_base = DW_OP_reg7 -> fb_adjust = 8 - 256 = -248
        // Variable at DW_OP_fbreg(+136) -> 136 + (-248) = -112
        let fb_adjust = 8 - 256;
        assert_eq!(136 + fb_adjust, -112);
    }

    #[test]
    fn test_get_or_insert_decl_function_dedup_and_sret() {
        let mut non_trivial = make_type(2, "class", "CA::String", Some(8), None, false);
        non_trivial.is_non_trivial_for_calls = true;
        let types = vec![
            make_type(1, "primitive", "void", Some(0), None, false),
            non_trivial,
            make_type(3, "pointer", "WARSCAPE::WS_SCENE *", Some(8), None, false),
        ];

        let mut decl_map: FnvHashMap<(i64, i64), i64> = FnvHashMap::default();
        let mut next_fid = 100;
        let mut functions = Vec::new();
        let mut parameters = Vec::new();

        let decl_ptr = RawVtableDecl {
            declaring_class_tid: 10,
            unit_id: 1,
            slot_index: 50,
            method_name: "scene".to_string(),
            qualified_name: "WARSCAPE::WS_ENGINE::scene".to_string(),
            linkage_name: None,
            return_type_id: Some(3),
            virtuality: 2,
            is_pure_virtual: true,
            is_inline: false,
            is_variadic: false,
            has_object_pointer: true,
            decl_file: None,
            decl_line: None,
            params: vec![RawDeclParam {
                name: Some("this".to_string()),
                type_id: 3,
                is_artificial: true,
                is_object_pointer: true,
            }],
        };

        let fid1 = get_or_insert_decl_function(
            &decl_ptr,
            &mut decl_map,
            &mut next_fid,
            &types,
            &mut functions,
            &mut parameters,
        );
        let fid2 = get_or_insert_decl_function(
            &decl_ptr,
            &mut decl_map,
            &mut next_fid,
            &types,
            &mut functions,
            &mut parameters,
        );
        assert_eq!(fid1, 100);
        assert_eq!(fid2, 100);
        assert_eq!(functions.len(), 1);
        assert!(functions[0].is_declaration);
        assert_eq!(functions[0].address, None);
        assert!(!functions[0].is_sret);
        assert_eq!(parameters.len(), 1);
        assert_eq!(parameters[0].storage_kind, "none");

        let decl_sret = RawVtableDecl {
            declaring_class_tid: 10,
            unit_id: 1,
            slot_index: 51,
            method_name: "name".to_string(),
            qualified_name: "WARSCAPE::WS_ENGINE::name".to_string(),
            linkage_name: None,
            return_type_id: Some(2),
            virtuality: 2,
            is_pure_virtual: true,
            is_inline: false,
            is_variadic: false,
            has_object_pointer: true,
            decl_file: None,
            decl_line: None,
            params: Vec::new(),
        };
        let fid3 = get_or_insert_decl_function(
            &decl_sret,
            &mut decl_map,
            &mut next_fid,
            &types,
            &mut functions,
            &mut parameters,
        );
        assert_eq!(fid3, 101);
        assert!(functions[1].is_sret);
    }

    #[test]
    fn test_normalize_bitfield_location_dwarf_v4_variants() {
        // DWARF v3/v4 MSB-relative `DW_AT_bit_offset` within a 4-byte storage unit at byte 0:
        // - bit_offset=31, bit_size=1 -> LSB bit 0 -> (byte 0, lsb 0, span 1)
        assert_eq!(
            normalize_bitfield_location(0, 4, None, Some(31), 1),
            (0, 0, 1)
        );
        // - bit_offset=27, bit_size=1 -> LSB bit 4 (0x10 mask, e.g. IMPOSTER_DATA::alive)
        assert_eq!(
            normalize_bitfield_location(0, 4, None, Some(27), 1),
            (0, 4, 1)
        );
        // - bit_offset=16, bit_size=4 -> LSB bit 12 -> (byte 1, lsb 4, span 1)
        assert_eq!(
            normalize_bitfield_location(0, 4, None, Some(16), 4),
            (1, 4, 1)
        );
        // - Cross-byte: bit_offset=21, bit_size=5 -> LSB bit 6 -> (byte 0, lsb 6, span 2)
        assert_eq!(
            normalize_bitfield_location(0, 4, None, Some(21), 5),
            (0, 6, 2)
        );
        // Explicit 1-byte storage unit (`DW_AT_byte_size = 1`): bit_offset=3, bit_size=1 -> LSB bit 4
        assert_eq!(
            normalize_bitfield_location(8, 1, None, Some(3), 1),
            (8, 4, 1)
        );
        // DWARF v4 `DW_AT_data_bit_offset` (LSB-relative from struct start):
        // - data_bit_offset=193, bit_size=1 -> (byte 24, lsb 1, span 1)
        assert_eq!(
            normalize_bitfield_location(0, 4, Some(193), None, 1),
            (24, 1, 1)
        );
        // - Cross-byte: data_bit_offset=15, bit_size=4 -> (byte 1, lsb 7, span 2)
        assert_eq!(
            normalize_bitfield_location(0, 4, Some(15), None, 4),
            (1, 7, 2)
        );
        // Fallback with neither offset attr
        assert_eq!(normalize_bitfield_location(4, 4, None, None, 3), (4, 0, 1));
    }

    #[test]
    fn test_resolve_member_spec_clang_negative_bit_offset() {
        // Clang 3.4.2 negative DW_AT_bit_offset = -bit_size on non-bitfield member
        let dll_loader = PendingMemberSpec {
            name: "m_dll_loader".to_string(),
            member_type_id: 10,
            byte_offset: 0,
            explicit_byte_size: None,
            data_bit_offset: None,
            msb_bit_offset: Some(-576),
            bit_size: Some(576),
            is_artificial: false,
        };
        let r1 = resolve_member_spec(dll_loader, 72);
        assert_eq!(r1.byte_offset, 0);
        assert_eq!(r1.byte_size, 72);
        assert_eq!(r1.bit_offset, None);
        assert_eq!(r1.bit_size, None);

        // decltype(nullptr) with msb_bit_offset = -64, bit_size = 64, fallback storage 1 -> 8 bytes
        let nullptr_mem = PendingMemberSpec {
            name: "second".to_string(),
            member_type_id: 11,
            byte_offset: 8,
            explicit_byte_size: None,
            data_bit_offset: None,
            msb_bit_offset: Some(-64),
            bit_size: Some(64),
            is_artificial: false,
        };
        let r2 = resolve_member_spec(nullptr_mem, 1);
        assert_eq!(r2.byte_offset, 8);
        assert_eq!(r2.byte_size, 8);
        assert_eq!(r2.bit_offset, None);
        assert_eq!(r2.bit_size, None);

        // Real bitfield (IMPOSTER_DATA::alive)
        let alive = PendingMemberSpec {
            name: "alive".to_string(),
            member_type_id: 12,
            byte_offset: 284,
            explicit_byte_size: Some(4),
            data_bit_offset: None,
            msb_bit_offset: Some(27),
            bit_size: Some(1),
            is_artificial: false,
        };
        let r3 = resolve_member_spec(alive, 4);
        assert_eq!(r3.byte_offset, 284);
        assert_eq!(r3.byte_size, 1);
        assert_eq!(r3.bit_offset, Some(4));
        assert_eq!(r3.bit_size, Some(1));
    }

    #[test]
    fn test_detect_copy_or_move_ctors_template_base_name() {
        let mut cu_types = FnvHashMap::default();
        cu_types.insert(
            10,
            CuType {
                kind: "struct",
                name: Some("TEMPLATE_HANDLE<53>".to_string()),
                qual_name: "WARSCAPE::TEMPLATE_HANDLE<53>".to_string(),
                byte_size: Some(4),
                target_off: None,
                array_count: None,
                containing_off: None,
                is_decl: false,
                has_virtual_method: false,
                has_destructor: false,
                has_virtual_dtor: false,
                members: Vec::new(),
                inherits: Vec::new(),
                enumerators: Vec::new(),
                virtual_methods: Vec::new(),
                static_member_linkages: Vec::new(),
            },
        );
        cu_types.insert(
            11,
            CuType {
                kind: "pointer",
                name: None,
                qual_name: "pointer::unit1::0xb".to_string(),
                byte_size: Some(8),
                target_off: Some(10),
                array_count: None,
                containing_off: None,
                is_decl: false,
                has_virtual_method: false,
                has_destructor: false,
                has_virtual_dtor: false,
                members: Vec::new(),
                inherits: Vec::new(),
                enumerators: Vec::new(),
                virtual_methods: Vec::new(),
                static_member_linkages: Vec::new(),
            },
        );
        cu_types.insert(
            12,
            CuType {
                kind: "const",
                name: None,
                qual_name: "const::unit1::0xc".to_string(),
                byte_size: None,
                target_off: Some(10),
                array_count: None,
                containing_off: None,
                is_decl: false,
                has_virtual_method: false,
                has_destructor: false,
                has_virtual_dtor: false,
                members: Vec::new(),
                inherits: Vec::new(),
                enumerators: Vec::new(),
                virtual_methods: Vec::new(),
                static_member_linkages: Vec::new(),
            },
        );
        cu_types.insert(
            13,
            CuType {
                kind: "reference",
                name: None,
                qual_name: "reference::unit1::0xd".to_string(),
                byte_size: Some(8),
                target_off: Some(12),
                array_count: None,
                containing_off: None,
                is_decl: false,
                has_virtual_method: false,
                has_destructor: false,
                has_virtual_dtor: false,
                members: Vec::new(),
                inherits: Vec::new(),
                enumerators: Vec::new(),
                virtual_methods: Vec::new(),
                static_member_linkages: Vec::new(),
            },
        );

        let mut cu_subprogs = FnvHashMap::default();
        cu_subprogs.insert(
            20,
            CuSubprog {
                name: Some("TEMPLATE_HANDLE".to_string()),
                qual_name: "WARSCAPE::TEMPLATE_HANDLE<53>::TEMPLATE_HANDLE".to_string(),
                linkage_name: None,
                enclosing_type_off: Some(10),
                containing_type_off: Some(10),
                return_type_off: None,
                specification_off: None,
                abstract_origin_off: None,
                object_pointer_off: None,
                low_pc: None,
                byte_size: None,
                vtable_slot_index: None,
                virtuality: 0,
                is_inline: false,
                is_decl: true,
                is_variadic: false,
                is_artificial: false,
                decl_file: None,
                decl_line: None,
                params: vec![
                    CuParam {
                        name: None,
                        type_off: Some(11),
                        is_artificial: true,
                        die_off: 21,
                        abstract_origin_off: None,
                        storage_kind: "none",
                        dwarf_reg: None,
                        reg_name: None,
                        stack_offset: None,
                    },
                    CuParam {
                        name: None,
                        type_off: Some(13),
                        is_artificial: false,
                        die_off: 22,
                        abstract_origin_off: None,
                        storage_kind: "none",
                        dwarf_reg: None,
                        reg_name: None,
                        stack_offset: None,
                    },
                ],
                variables: Vec::new(),
                inlines: Vec::new(),
            },
        );

        let candidates = collect_copy_or_move_ctor_candidates(&cu_types, &cu_subprogs);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].0, 10);
        assert!(!candidates[0].1);

        let mut types = vec![make_type(
            1,
            "struct",
            "WARSCAPE::TEMPLATE_HANDLE<53>",
            Some(4),
            None,
            false,
        )];
        let mut ctor_sym_names = HashSet::new();
        ctor_sym_names.insert("_ZN8WARSCAPE15TEMPLATE_HANDLEILi53EEC2ERKS1_".to_string());
        let verified_candidates = vec![CandidateCopyCtor {
            class_tid: 1,
            has_concrete_def: false,
            linkage_name: Some("_ZN8WARSCAPE15TEMPLATE_HANDLEILi53EEC2ERKS1_".to_string()),
        }];
        apply_verified_copy_or_move_ctors(
            &mut types,
            &verified_candidates,
            &ctor_sym_names,
            &HashMap::new(),
        );
        assert!(types[0].is_non_trivial_for_calls);
    }

    #[test]
    fn test_std_pair_decl_only_copy_ctor_remains_trivial() {
        let mut types = vec![make_type(
            1,
            "struct",
            "std::pair<int, int>",
            Some(8),
            None,
            false,
        )];
        let candidates = vec![CandidateCopyCtor {
            class_tid: 1,
            has_concrete_def: false,
            linkage_name: None,
        }];
        apply_verified_copy_or_move_ctors(
            &mut types,
            &candidates,
            &HashSet::new(),
            &HashMap::new(),
        );
        assert!(!types[0].is_non_trivial_for_calls);
    }

    #[test]
    fn test_empirical_rdi_rsi_witness_overrides_triviality() {
        let mut pair_t = make_type(2, "struct", "std::pair<int, int>", Some(16), None, false);
        pair_t.is_non_trivial_for_calls = true;
        let types_base = vec![
            make_type(1, "primitive", "void", Some(0), None, false),
            pair_t,
            make_type(3, "pointer", "void *", Some(8), None, false),
        ];
        let mut types = types_base;
        let functions = vec![FunctionRow {
            function_id: 1,
            unit_id: 1,
            address: Some(0x1de0b20),
            byte_size: Some(32),
            linkage_name: None,
            qualified_name: "make_pair_like".to_string(),
            containing_type_id: None,
            return_type_id: Some(2),
            vtable_slot_index: None,
            virtuality: 0,
            is_inline: false,
            is_declaration: false,
            is_variadic: false,
            has_object_pointer: false,
            is_sret: true,
            decl_file: None,
            decl_line: None,
        }];
        let mut func_param0_info = FnvHashMap::default();
        func_param0_info.insert(1, (5, 3)); // param[0] is RDI (5), pointer (3)

        apply_empirical_rdi_rsi_triviality(&mut types, &functions, &func_param0_info);
        assert!(!types[1].is_non_trivial_for_calls);
    }

    #[test]
    fn test_inlined_copy_ctor_marks_has_concrete_def() {
        let mut types = vec![make_type(1, "class", "VEC::iterator", Some(8), None, false)];
        let mut cu_types = FnvHashMap::default();
        cu_types.insert(
            10,
            CuType {
                kind: "class",
                name: Some("iterator".to_string()),
                qual_name: "VEC::iterator".to_string(),
                byte_size: Some(8),
                target_off: None,
                array_count: None,
                containing_off: None,
                is_decl: false,
                has_virtual_method: false,
                has_destructor: false,
                has_virtual_dtor: false,
                members: Vec::new(),
                inherits: Vec::new(),
                enumerators: Vec::new(),
                virtual_methods: Vec::new(),
                static_member_linkages: Vec::new(),
            },
        );
        cu_types.insert(
            11,
            CuType {
                kind: "reference",
                name: None,
                qual_name: "VEC::iterator &".to_string(),
                byte_size: Some(8),
                target_off: Some(10),
                array_count: None,
                containing_off: None,
                is_decl: false,
                has_virtual_method: false,
                has_destructor: false,
                has_virtual_dtor: false,
                members: Vec::new(),
                inherits: Vec::new(),
                enumerators: Vec::new(),
                virtual_methods: Vec::new(),
                static_member_linkages: Vec::new(),
            },
        );
        let mut cu_subprogs = FnvHashMap::default();
        cu_subprogs.insert(
            20,
            CuSubprog {
                name: Some("iterator".to_string()),
                qual_name: "VEC::iterator::iterator".to_string(),
                linkage_name: None,
                enclosing_type_off: Some(10),
                containing_type_off: Some(10),
                return_type_off: None,
                specification_off: None,
                abstract_origin_off: None,
                object_pointer_off: None,
                low_pc: None,
                byte_size: None,
                vtable_slot_index: None,
                virtuality: 0,
                is_inline: true,
                is_decl: false,
                is_variadic: false,
                is_artificial: false,
                decl_file: None,
                decl_line: None,
                params: vec![
                    CuParam {
                        name: Some("this".to_string()),
                        type_off: None,
                        is_artificial: true,
                        die_off: 21,
                        abstract_origin_off: None,
                        storage_kind: "none",
                        dwarf_reg: None,
                        reg_name: None,
                        stack_offset: None,
                    },
                    CuParam {
                        name: Some("other".to_string()),
                        type_off: Some(11),
                        is_artificial: false,
                        die_off: 22,
                        abstract_origin_off: None,
                        storage_kind: "none",
                        dwarf_reg: None,
                        reg_name: None,
                        stack_offset: None,
                    },
                ],
                variables: Vec::new(),
                inlines: Vec::new(),
            },
        );
        let detected = collect_copy_or_move_ctor_candidates(&cu_types, &cu_subprogs);
        assert_eq!(detected.len(), 1);
        assert!(detected[0].1);
        let candidates = vec![CandidateCopyCtor {
            class_tid: 1,
            has_concrete_def: detected[0].1,
            linkage_name: detected[0].2.clone(),
        }];
        apply_verified_copy_or_move_ctors(
            &mut types,
            &candidates,
            &HashSet::new(),
            &HashMap::new(),
        );
        assert!(types[0].is_non_trivial_for_calls);
    }

    #[test]
    fn test_empirical_rsi_marks_inlined_copy_ctor_non_trivial() {
        let iter_t = make_type(2, "class", "VEC::iterator", Some(8), None, false);
        let mut types = vec![
            make_type(1, "primitive", "void", Some(0), None, false),
            iter_t,
            make_type(3, "pointer", "void *", Some(8), None, false),
        ];
        let functions = vec![FunctionRow {
            function_id: 1,
            unit_id: 1,
            address: Some(0x13fc540),
            byte_size: Some(64),
            linkage_name: None,
            qualified_name: "std::remove_if".to_string(),
            containing_type_id: None,
            return_type_id: Some(2),
            vtable_slot_index: None,
            virtuality: 0,
            is_inline: false,
            is_declaration: false,
            is_variadic: false,
            has_object_pointer: false,
            is_sret: false,
            decl_file: None,
            decl_line: None,
        }];
        let mut func_param0_info = FnvHashMap::default();
        func_param0_info.insert(1, (4, 3)); // param[0] is RSI (4), pointer (3)

        apply_empirical_rdi_rsi_triviality(&mut types, &functions, &func_param0_info);
        assert!(types[1].is_non_trivial_for_calls);
    }

    #[test]
    fn test_parse_op_addr_variants() {
        let enc = gimli::Encoding {
            format: gimli::Format::Dwarf32,
            version: 4,
            address_size: 8,
        };
        // DW_OP_addr(0x57d0a0) = [0x03, 8-byte LE]
        let mut valid_bytes = vec![0x03u8];
        valid_bytes.extend_from_slice(&0x57d0a0u64.to_le_bytes());
        assert_eq!(
            parse_op_addr_expr(
                gimli::Expression(gimli::EndianSlice::new(
                    &valid_bytes,
                    gimli::RunTimeEndian::Little
                )),
                enc
            ),
            Some(0x57d0a0)
        );

        // DW_OP_addr(0) -> rejected
        let mut zero_bytes = vec![0x03u8];
        zero_bytes.extend_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            parse_op_addr_expr(
                gimli::Expression(gimli::EndianSlice::new(
                    &zero_bytes,
                    gimli::RunTimeEndian::Little
                )),
                enc
            ),
            None
        );

        // Multi-op: DW_OP_addr(0x57d0a0) + DW_OP_plus_uconst(8) -> rejected
        let mut multi_bytes = valid_bytes.clone();
        multi_bytes.extend_from_slice(&[0x23, 0x08]);
        assert_eq!(
            parse_op_addr_expr(
                gimli::Expression(gimli::EndianSlice::new(
                    &multi_bytes,
                    gimli::RunTimeEndian::Little
                )),
                enc
            ),
            None
        );

        // TLS: DW_OP_const8u(0) + DW_OP_GNU_push_tls_address (0xe0) -> rejected
        let mut tls_bytes = vec![0x0eu8];
        tls_bytes.extend_from_slice(&0u64.to_le_bytes());
        tls_bytes.push(0xe0);
        assert_eq!(
            parse_op_addr_expr(
                gimli::Expression(gimli::EndianSlice::new(
                    &tls_bytes,
                    gimli::RunTimeEndian::Little
                )),
                enc
            ),
            None
        );
    }

    #[test]
    fn test_global_dedup_precedence() {
        let types = vec![
            make_type(1, "primitive", "void", Some(0), None, false),
            make_type(2, "class", "DeclOnly", None, None, true),
            make_type(3, "class", "Concrete", Some(8), None, false),
        ];
        let g_decl = PendingGlobal {
            unit_id: 1,
            address: 0x57d0a0,
            linkage_name: None,
            qualified_name: "s_inst".to_string(),
            type_id: 2,
            is_static_member: false,
        };
        let g_concrete = PendingGlobal {
            unit_id: 5,
            address: 0x57d0a0,
            linkage_name: Some("_ZN1C6s_instE".to_string()),
            qualified_name: "C::s_inst".to_string(),
            type_id: 3,
            is_static_member: true,
        };
        assert!(should_replace_global(&g_decl, &g_concrete, &types));
        assert!(!should_replace_global(&g_concrete, &g_decl, &types));
    }

    #[test]
    fn test_resolve_ptr_to_member_sizes() {
        let mut types = vec![
            make_type(1, "primitive", "void", Some(0), None, false),
            make_type(2, "primitive", "int", Some(4), None, false),
            make_type(3, "subroutine", "void()", None, None, false),
            make_type(4, "typedef", "fn_t", None, Some(3), false),
            make_type(5, "ptr_to_member", "pm_data", None, Some(2), false),
            make_type(6, "ptr_to_member", "pm_func", None, Some(4), false),
        ];
        resolve_ptr_to_member_sizes(&mut types);
        assert_eq!(types[4].byte_size, Some(8));
        assert_eq!(types[5].byte_size, Some(16));
    }

    #[test]
    fn test_classify_sysv_abi_class() {
        let mut pair_t = make_type(9, "struct", "std::pair<int, void*>", Some(16), None, false);
        pair_t.is_non_trivial_for_calls = false;
        let mut nontrivial_t = make_type(15, "class", "CA::String", Some(8), None, false);
        nontrivial_t.is_non_trivial_for_calls = true;
        let mut arr2_float = make_type(16, "array", "float[2]", Some(8), Some(3), false);
        arr2_float.array_count = Some(2);

        let mut empty_nontriv = make_type(21, "class", "EmptyNonTriv", Some(1), None, false);
        empty_nontriv.is_non_trivial_for_calls = true;
        let mut empty_stl = make_type(23, "struct", "std::__detail::EmptyStub", Some(1), None, false);
        empty_stl.is_stl_stub = true;

        let types = vec![
            make_type(1, "primitive", "void", Some(0), None, false),
            make_type(2, "primitive", "int", Some(4), None, false),
            make_type(3, "primitive", "float", Some(4), None, false),
            make_type(4, "primitive", "double", Some(8), None, false),
            make_type(5, "primitive", "long double", Some(16), None, false),
            make_type(6, "pointer", "void *", Some(8), None, false),
            make_type(7, "ptr_to_member", "pm8", Some(8), Some(2), false),
            make_type(8, "ptr_to_member", "pm16", Some(16), None, false),
            pair_t,
            make_type(10, "struct", "Vec2f", Some(8), None, false),
            make_type(11, "struct", "Vec3f", Some(12), None, false),
            make_type(12, "struct", "Vec2d", Some(16), None, false),
            make_type(13, "struct", "DerivedVec", Some(16), None, false),
            make_type(14, "struct", "Mixed", Some(16), None, false),
            nontrivial_t,
            arr2_float,
            make_type(17, "struct", "PackedFloat", Some(5), None, false),
            make_type(18, "struct", "TooBig", Some(24), None, false),
            make_type(19, "struct", "Empty1B", Some(1), None, false),
            make_type(20, "struct", "EmptyDerived", Some(1), None, false),
            empty_nontriv,
            make_type(22, "struct", "EmptyWithEmptyMember", Some(2), None, false),
            empty_stl,
        ];

        let mut raw_direct_members: FnvHashMap<i64, Vec<RawMemberSpec>> = FnvHashMap::default();
        raw_direct_members.insert(
            9,
            vec![
                make_member("first", 2, 0, 4),
                make_member("second", 6, 8, 8),
            ],
        );
        raw_direct_members.insert(
            10,
            vec![make_member("x", 3, 0, 4), make_member("y", 3, 4, 4)],
        );
        raw_direct_members.insert(
            11,
            vec![
                make_member("x", 3, 0, 4),
                make_member("y", 3, 4, 4),
                make_member("z", 3, 8, 4),
            ],
        );
        raw_direct_members.insert(
            12,
            vec![make_member("x", 4, 0, 8), make_member("y", 4, 8, 8)],
        );
        raw_direct_members.insert(13, vec![make_member("zw", 16, 8, 8)]);
        raw_direct_members.insert(
            14,
            vec![make_member("f", 3, 0, 4), make_member("p", 6, 8, 8)],
        );
        raw_direct_members.insert(
            17,
            vec![make_member("b", 2, 0, 1), make_member("f", 3, 1, 4)],
        );
        raw_direct_members.insert(
            22,
            vec![make_member("a", 19, 0, 1), make_member("b", 19, 1, 1)],
        );

        let mut raw_direct_inherits: RawDirectInheritsMap = FnvHashMap::default();
        raw_direct_inherits.insert(13, vec![(10, Some(0), None, false)]);
        raw_direct_inherits.insert(20, vec![(19, Some(0), None, false)]);
        raw_direct_inherits.insert(23, vec![(19, Some(0), None, false)]);

        let cls =
            |id| classify_sysv_abi_class(id, &types, &raw_direct_members, &raw_direct_inherits);
        assert_eq!(cls(1), None);
        assert_eq!(cls(2).as_deref(), Some("int"));
        assert_eq!(cls(3).as_deref(), Some("sse"));
        assert_eq!(cls(4).as_deref(), Some("sse"));
        assert_eq!(cls(5).as_deref(), Some("memory"));
        assert_eq!(cls(6).as_deref(), Some("int"));
        assert_eq!(cls(7).as_deref(), Some("int"));
        assert_eq!(cls(8).as_deref(), Some("int,int"));
        assert_eq!(cls(9).as_deref(), Some("int,int"));
        assert_eq!(cls(10).as_deref(), Some("sse"));
        assert_eq!(cls(11).as_deref(), Some("sse,sse"));
        assert_eq!(cls(12).as_deref(), Some("sse,sse"));
        assert_eq!(cls(13).as_deref(), Some("sse,sse"));
        assert_eq!(cls(14).as_deref(), Some("sse,int"));
        assert_eq!(cls(15).as_deref(), Some("memory"));
        assert_eq!(cls(17).as_deref(), Some("memory"));
        assert_eq!(cls(18).as_deref(), Some("memory"));
        assert_eq!(cls(19).as_deref(), Some("no_class"));
        assert_eq!(cls(20).as_deref(), Some("no_class"));
        assert_eq!(cls(21).as_deref(), Some("memory"));
        assert_eq!(cls(22).as_deref(), Some("no_class"));
        assert_eq!(cls(23).as_deref(), Some("int"));
    }

    #[test]
    fn test_classify_sysv_abi_class_stl_stub_nullptr_and_empty_base() {
        let mut stl_iter = make_type(
            1,
            "struct",
            "std::__detail::_Node_iterator<int, false, true>",
            Some(8),
            None,
            false,
        );
        stl_iter.is_stl_stub = true;

        let nullptr_t = make_type(2, "primitive", "decltype(nullptr)", None, None, false);
        let bool_t = make_type(3, "primitive", "bool", Some(1), None, false);
        let ptr_t = make_type(4, "pointer", "const void *", Some(8), None, false);
        let empty_base = make_type(5, "struct", "std::iterator<tag, int>", Some(1), None, false);
        let pair_iter_bool = make_type(6, "struct", "std::pair<iter, bool>", Some(16), None, false);
        let pair_ptr_null = make_type(
            7,
            "struct",
            "std::pair<const void *, nullptr_t>",
            Some(16),
            None,
            false,
        );
        let rev_iter = make_type(
            8,
            "class",
            "std::reverse_iterator<iter>",
            Some(16),
            None,
            false,
        );

        let types = vec![
            stl_iter,
            nullptr_t,
            bool_t,
            ptr_t,
            empty_base,
            pair_iter_bool,
            pair_ptr_null,
            rev_iter,
        ];

        let mut raw_direct_members: FnvHashMap<i64, Vec<RawMemberSpec>> = FnvHashMap::default();
        raw_direct_members.insert(
            6,
            vec![
                make_member("first", 1, 0, 8),
                make_member("second", 3, 8, 1),
            ],
        );
        raw_direct_members.insert(
            7,
            vec![
                make_member("first", 4, 0, 8),
                make_member("second", 2, 8, 8),
            ],
        );
        raw_direct_members.insert(8, vec![make_member("current", 1, 8, 8)]);

        let mut raw_direct_inherits: RawDirectInheritsMap = FnvHashMap::default();
        raw_direct_inherits.insert(8, vec![(5, Some(0), None, false)]);

        let cls =
            |id| classify_sysv_abi_class(id, &types, &raw_direct_members, &raw_direct_inherits);
        assert_eq!(cls(1).as_deref(), Some("int"));
        assert_eq!(cls(6).as_deref(), Some("int,int"));
        assert_eq!(cls(7).as_deref(), Some("int,int"));
        assert_eq!(cls(8).as_deref(), Some("int,int"));
    }

    #[test]
    fn test_propagate_sret_to_adjusting_thunks() {
        assert_eq!(
            strip_adjusting_thunk_prefix("_ZThn32_NK12EMPIREBATTLE4UNIT3fooEv").as_deref(),
            Some("_ZNK12EMPIREBATTLE4UNIT3fooEv")
        );
        assert_eq!(
            strip_adjusting_thunk_prefix("_ZTv0_n24_NK3FOO3barEv").as_deref(),
            Some("_ZNK3FOO3barEv")
        );
        assert_eq!(strip_adjusting_thunk_prefix("_ZN3FOO3barEv"), None);

        let make_fn = |fid: i64, linkage: &str, ret_tid: Option<i64>, is_sret: bool| FunctionRow {
            function_id: fid,
            unit_id: 1,
            address: Some(0x400000 + fid * 0x10),
            byte_size: Some(16),
            linkage_name: Some(linkage.to_string()),
            qualified_name: linkage.to_string(),
            containing_type_id: None,
            return_type_id: ret_tid,
            vtable_slot_index: None,
            virtuality: 0,
            is_inline: false,
            is_declaration: false,
            is_variadic: false,
            has_object_pointer: true,
            is_sret,
            decl_file: None,
            decl_line: None,
        };

        let mut functions = vec![
            make_fn(1, "_ZNK4UNIT3posEv", Some(42), true),
            make_fn(2, "_ZThn32_NK4UNIT3posEv", None, false),
            make_fn(3, "_ZNK4UNIT2idEv", Some(2), false),
            make_fn(4, "_ZThn32_NK4UNIT2idEv", None, false),
            make_fn(5, "_ZTv0_n24_NK4UNIT7missingEv", None, false),
        ];
        let mut func_id_by_linkage: HashMap<String, i64> = HashMap::new();
        for f in &functions {
            if let Some(ref l) = f.linkage_name {
                func_id_by_linkage.insert(l.clone(), f.function_id);
            }
        }
        let mut func_param0_info: FnvHashMap<i64, (i64, i64)> = FnvHashMap::default();
        func_param0_info.insert(5, (4, 1));

        propagate_sret_to_adjusting_thunks(&mut functions, &func_id_by_linkage, &func_param0_info);

        assert!(functions[1].is_sret);
        assert_eq!(functions[1].return_type_id, Some(42));
        assert!(!functions[3].is_sret);
        assert_eq!(functions[3].return_type_id, None);
        assert!(functions[4].is_sret);
    }

    #[test]
    fn test_align_concrete_params_clang_reordered() {
        let make_type = |id: i64, kind: &'static str, qn: &str| TypeRow {
            type_id: id,
            kind,
            qualified_name: qn.to_string(),
            byte_size: Some(8),
            target_type_id: None,
            array_count: None,
            containing_type_id: None,
            vtable_symbol: None,
            vtable_address: None,
            is_declaration: false,
            is_non_trivial_for_calls: false,
            is_stl_stub: false,
            is_referenced: false,
            abi_class: None,
        };
        let types = vec![
            make_type(1, "primitive", "void"),
            make_type(2, "pointer", "FACTION *"),
            make_type(3, "reference", "CHARACTER &"),
            make_type(4, "primitive", "bool"),
        ];
        let mut cu_to_global_type = FnvHashMap::default();
        cu_to_global_type.insert(101, 2);
        cu_to_global_type.insert(102, 3);
        cu_to_global_type.insert(103, 4);

        let make_sp = |obj: Option<usize>, params: Vec<CuParam>| CuSubprog {
            name: Some("f".to_string()),
            qual_name: "C::f".to_string(),
            linkage_name: None,
            enclosing_type_off: None,
            containing_type_off: None,
            return_type_off: None,
            specification_off: None,
            abstract_origin_off: None,
            object_pointer_off: obj,
            low_pc: None,
            byte_size: None,
            vtable_slot_index: None,
            virtuality: 0,
            is_inline: false,
            is_decl: false,
            is_variadic: false,
            is_artificial: false,
            decl_file: None,
            decl_line: None,
            params,
            variables: Vec::new(),
            inlines: Vec::new(),
        };
        let mk_p =
            |name: Option<&str>, toff: usize, art: bool, die: usize, reg: Option<(i64, &str)>| {
                CuParam {
                    name: name.map(|s| s.to_string()),
                    type_off: Some(toff),
                    is_artificial: art,
                    die_off: die,
                    abstract_origin_off: None,
                    storage_kind: if reg.is_some() { "register" } else { "none" },
                    dwarf_reg: reg.map(|r| r.0),
                    reg_name: reg.map(|r| r.1.to_string()),
                    stack_offset: None,
                }
            };

        // Case 1: `[this, check_allies, character]` vs decl `[this, character, check_allies]`
        let decl1 = make_sp(
            None,
            vec![
                mk_p(None, 101, true, 10, None),
                mk_p(None, 102, false, 11, None),
                mk_p(None, 103, false, 12, None),
            ],
        );
        let conc1 = make_sp(
            Some(20),
            vec![
                mk_p(Some("this"), 101, true, 20, Some((5, "RDI"))),
                mk_p(Some("check_allies"), 103, false, 21, None),
                mk_p(Some("character"), 102, false, 22, None),
            ],
        );
        let res1 = align_concrete_params(
            &conc1,
            Some(&decl1),
            None,
            Some(20),
            &cu_to_global_type,
            &types,
        );
        let names1: Vec<_> = res1
            .iter()
            .map(|a| a.concrete.and_then(|p| p.name.as_deref()).unwrap_or(""))
            .collect();
        assert_eq!(names1, vec!["this", "character", "check_allies"]);

        // Case 2: `[allow_embark, this, pos, src]` vs decl `[this, pos, src, allow_embark]`
        let decl2 = make_sp(
            None,
            vec![
                mk_p(None, 101, true, 30, None),
                mk_p(None, 102, false, 31, None),
                mk_p(None, 103, false, 32, None),
            ],
        );
        let conc2 = make_sp(
            Some(41),
            vec![
                mk_p(Some("allow_embark"), 103, false, 40, None),
                mk_p(Some("this"), 101, true, 41, Some((5, "RDI"))),
                mk_p(Some("pos"), 102, false, 42, None),
            ],
        );
        let res2 = align_concrete_params(
            &conc2,
            Some(&decl2),
            None,
            Some(41),
            &cu_to_global_type,
            &types,
        );
        let names2: Vec<_> = res2
            .iter()
            .map(|a| a.concrete.and_then(|p| p.name.as_deref()).unwrap_or(""))
            .collect();
        assert_eq!(names2, vec!["this", "pos", "allow_embark"]);
        assert_eq!(res2[0].concrete.and_then(|p| p.dwarf_reg), Some(5));
    }

    #[test]
    fn test_align_concrete_params_preserves_artificial_vtt() {
        let make_type = |id: i64, kind: &'static str, qn: &str| TypeRow {
            type_id: id,
            kind,
            qualified_name: qn.to_string(),
            byte_size: Some(8),
            target_type_id: None,
            array_count: None,
            containing_type_id: None,
            vtable_symbol: None,
            vtable_address: None,
            is_declaration: false,
            is_non_trivial_for_calls: false,
            is_stl_stub: false,
            is_referenced: false,
            abi_class: None,
        };
        let types = vec![
            make_type(1, "primitive", "void"),
            make_type(2, "pointer", "FACTION *"),
            make_type(3, "pointer", "void **"),
            make_type(4, "primitive", "int"),
            make_type(5, "pointer", "void *"),
        ];
        let mut cu_to_global_type = FnvHashMap::default();
        cu_to_global_type.insert(101, 2);
        cu_to_global_type.insert(102, 3);
        cu_to_global_type.insert(103, 4);
        cu_to_global_type.insert(104, 5);

        let make_sp = |obj: Option<usize>, params: Vec<CuParam>| CuSubprog {
            name: Some("FACTION".to_string()),
            qual_name: "EMPIRECAMPAIGN::FACTION::FACTION".to_string(),
            linkage_name: None,
            enclosing_type_off: None,
            containing_type_off: None,
            return_type_off: None,
            specification_off: None,
            abstract_origin_off: None,
            object_pointer_off: obj,
            low_pc: None,
            byte_size: None,
            vtable_slot_index: None,
            virtuality: 0,
            is_inline: false,
            is_decl: false,
            is_variadic: false,
            is_artificial: false,
            decl_file: None,
            decl_line: None,
            params,
            variables: Vec::new(),
            inlines: Vec::new(),
        };
        let mk_p =
            |name: Option<&str>, toff: usize, art: bool, die: usize, reg: Option<(i64, &str)>| {
                CuParam {
                    name: name.map(|s| s.to_string()),
                    type_off: Some(toff),
                    is_artificial: art,
                    die_off: die,
                    abstract_origin_off: None,
                    storage_kind: if reg.is_some() { "register" } else { "none" },
                    dwarf_reg: reg.map(|r| r.0),
                    reg_name: reg.map(|r| r.1.to_string()),
                    stack_offset: None,
                }
            };

        let decl = make_sp(
            None,
            vec![
                mk_p(None, 101, true, 10, None),
                mk_p(None, 103, false, 11, None),
                mk_p(None, 104, false, 12, None),
            ],
        );
        let conc = make_sp(
            Some(20),
            vec![
                mk_p(Some("this"), 101, true, 20, Some((5, "RDI"))),
                mk_p(Some("vtt"), 102, true, 21, Some((4, "RSI"))),
                mk_p(Some("access"), 103, false, 22, Some((1, "RDX"))),
                mk_p(Some("parent"), 104, false, 23, Some((2, "RCX"))),
            ],
        );
        let res = align_concrete_params(
            &conc,
            Some(&decl),
            None,
            Some(20),
            &cu_to_global_type,
            &types,
        );
        let names: Vec<_> = res
            .iter()
            .map(|a| a.concrete.and_then(|p| p.name.as_deref()).unwrap_or(""))
            .collect();
        assert_eq!(names, vec!["this", "vtt", "access", "parent"]);
    }

    #[test]
    fn test_align_concrete_params_merges_distinct_type_ids_same_qname() {
        let make_type = |id: i64, kind: &'static str, qn: &str| TypeRow {
            type_id: id,
            kind,
            qualified_name: qn.to_string(),
            byte_size: Some(8),
            target_type_id: None,
            array_count: None,
            containing_type_id: None,
            vtable_symbol: None,
            vtable_address: None,
            is_declaration: false,
            is_non_trivial_for_calls: false,
            is_stl_stub: false,
            is_referenced: false,
            abi_class: None,
        };
        let types = vec![
            make_type(1, "pointer", "lua_State *"),
            make_type(2, "pointer", "lua_State *"),
            make_type(
                3,
                "class",
                "EMPIRECAMPAIGN::GARRISON_RESIDENCE::BUILDING_CONST_ITERATOR",
            ),
        ];
        let mut cu_to_global_type = FnvHashMap::default();
        cu_to_global_type.insert(101, 1);
        cu_to_global_type.insert(102, 2);
        cu_to_global_type.insert(103, 3);

        let make_sp = |params: Vec<CuParam>| CuSubprog {
            name: Some("create_list_and_push_to_stack_overload".to_string()),
            qual_name: "BUILDING_LIST_SCRIPT_INTERFACE::create_list_and_push_to_stack_overload"
                .to_string(),
            linkage_name: None,
            enclosing_type_off: None,
            containing_type_off: None,
            return_type_off: None,
            specification_off: None,
            abstract_origin_off: None,
            object_pointer_off: None,
            low_pc: None,
            byte_size: None,
            vtable_slot_index: None,
            virtuality: 0,
            is_inline: false,
            is_decl: false,
            is_variadic: false,
            is_artificial: false,
            decl_file: None,
            decl_line: None,
            params,
            variables: Vec::new(),
            inlines: Vec::new(),
        };
        let mk_p =
            |name: Option<&str>, toff: usize, die: usize, reg: Option<(i64, &str)>| CuParam {
                name: name.map(|s| s.to_string()),
                type_off: Some(toff),
                is_artificial: false,
                die_off: die,
                abstract_origin_off: None,
                storage_kind: if reg.is_some() { "register" } else { "none" },
                dwarf_reg: reg.map(|r| r.0),
                reg_name: reg.map(|r| r.1.to_string()),
                stack_offset: None,
            };

        let decl = make_sp(vec![
            mk_p(None, 102, 10, None),
            mk_p(None, 103, 11, None),
            mk_p(None, 103, 12, None),
        ]);
        let conc = make_sp(vec![
            mk_p(Some("ls"), 101, 20, Some((5, "RDI"))),
            mk_p(Some("begin"), 103, 21, None),
            mk_p(Some("end"), 103, 22, None),
        ]);
        let res = align_concrete_params(&conc, Some(&decl), None, None, &cu_to_global_type, &types);
        assert_eq!(res.len(), 3);
        let names: Vec<_> = res
            .iter()
            .map(|a| a.concrete.and_then(|p| p.name.as_deref()).unwrap_or(""))
            .collect();
        assert_eq!(names, vec!["ls", "begin", "end"]);
        assert_eq!(res[0].decl.map(|d| d.die_off), Some(10));
    }

    #[test]
    fn test_walk_subprog_body_extracts_local_statics_when_low_pc_none() {
        use gimli::write::{Address, AttributeValue, DwarfUnit, EndianVec, Expression, Sections};

        let enc = gimli::Encoding {
            format: gimli::Format::Dwarf32,
            version: 4,
            address_size: 8,
        };
        let mut wunit = DwarfUnit::new(enc);
        let root = wunit.unit.root();
        let subprog_id = wunit.unit.add(root, gimli::DW_TAG_subprogram);
        wunit
            .unit
            .get_mut(subprog_id)
            .set(gimli::DW_AT_name, AttributeValue::String(b"foo".to_vec()));

        // 1. Lexical block containing a linkage-named static (no DW_OP_addr) + a plain auto var
        let block_id = wunit.unit.add(subprog_id, gimli::DW_TAG_lexical_block);
        let static_link_id = wunit.unit.add(block_id, gimli::DW_TAG_variable);
        {
            let e = wunit.unit.get_mut(static_link_id);
            e.set(
                gimli::DW_AT_name,
                AttributeValue::String(b"s_link".to_vec()),
            );
            e.set(
                gimli::DW_AT_linkage_name,
                AttributeValue::String(b"_ZZ3foovE6s_link".to_vec()),
            );
        }
        let auto_id = wunit.unit.add(block_id, gimli::DW_TAG_variable);
        wunit.unit.get_mut(auto_id).set(
            gimli::DW_AT_name,
            AttributeValue::String(b"auto_local".to_vec()),
        );

        // 2. Inlined subroutine containing a DW_OP_addr static
        let inl_id = wunit.unit.add(subprog_id, gimli::DW_TAG_inlined_subroutine);
        let static_addr_id = wunit.unit.add(inl_id, gimli::DW_TAG_variable);
        {
            let mut expr = Expression::new();
            expr.op_addr(Address::Constant(0x4f1_7e70));
            let e = wunit.unit.get_mut(static_addr_id);
            e.set(
                gimli::DW_AT_name,
                AttributeValue::String(b"s_inlined".to_vec()),
            );
            e.set(gimli::DW_AT_location, AttributeValue::Exprloc(expr));
        }

        let mut sections = Sections::new(EndianVec::new(gimli::LittleEndian));
        wunit.write(&mut sections).expect("write DWARF unit");
        let dwarf = gimli::Dwarf::load(|id| {
            let bytes = sections.get(id).map(|s| s.slice()).unwrap_or(&[]);
            Ok::<_, gimli::Error>(gimli::EndianSlice::new(bytes, gimli::RunTimeEndian::Little))
        })
        .expect("load DWARF sections");
        let mut headers = dwarf.units();
        let header = headers.next().expect("unit").expect("header");
        let unit = dwarf.unit(header).expect("parse unit");
        let unit_ref = unit.unit_ref(&dwarf);

        let mut tree = unit_ref.entries_tree(None).expect("tree");
        let cu_root = tree.root().expect("root");
        let mut children = cu_root.children();
        let sp_node = children.next().expect("next").expect("subprog node");

        let mut ns_stack = vec!["NS".to_string(), "foo".to_string()];
        let mut params = Vec::new();
        let mut is_variadic = false;
        let mut variables = Vec::new();
        let mut inlines = Vec::new();
        let mut cu_types = FnvHashMap::default();
        let mut cu_subprogs = FnvHashMap::default();
        let mut cu_global_decls = FnvHashMap::default();
        let mut cu_globals = Vec::new();
        let eh_cfa = EhCfaIndex {
            entries: Vec::new(),
        };
        let cfa_ctx = FrameCfaContext {
            fb_adjust: 0,
            rsp_cfa: 8,
            rbp_cfa: 16,
        };

        walk_subprog_body(
            1,
            &unit_ref,
            sp_node,
            &mut ns_stack,
            None,
            0,
            0,
            cfa_ctx,
            true,
            &eh_cfa,
            &mut params,
            &mut is_variadic,
            &mut variables,
            &mut inlines,
            &mut cu_types,
            &mut cu_subprogs,
            &mut cu_global_decls,
            &mut cu_globals,
        );

        assert!(variables.is_empty(), "no stack vars when low_pc is None");
        assert!(inlines.is_empty(), "no inline ranges when low_pc is None");
        assert_eq!(cu_globals.len(), 2);
        assert_eq!(
            cu_globals[0].linkage_name.as_deref(),
            Some("_ZZ3foovE6s_link")
        );
        assert_eq!(cu_globals[0].addr, None);
        assert_eq!(cu_globals[1].name.as_deref(), Some("s_inlined"));
        assert_eq!(cu_globals[1].addr, Some(0x4f1_7e70));
    }

    #[test]
    fn test_align_concrete_params_unwraps_nested_typedef_and_qualifiers() {
        // Decl uses `const SOURCE_EFFECT_PAIR &` (typedef -> std::pair<int, int>),
        // concrete definition uses `const std::pair<int, int> &`.
        let types = vec![
            make_type(1, "pointer", "SOURCED_EFFECT_LIST *", Some(8), None, false),
            make_type(2, "struct", "std::pair<int, int>", Some(8), None, false),
            make_type(3, "typedef", "SOURCE_EFFECT_PAIR", None, Some(2), false),
            make_type(4, "const", "const SOURCE_EFFECT_PAIR", None, Some(3), false),
            make_type(
                5,
                "reference",
                "const SOURCE_EFFECT_PAIR &",
                Some(8),
                Some(4),
                false,
            ),
            make_type(
                6,
                "const",
                "const std::pair<int, int>",
                None,
                Some(2),
                false,
            ),
            make_type(
                7,
                "reference",
                "const std::pair<int, int> &",
                Some(8),
                Some(6),
                false,
            ),
        ];
        let mut cu_to_global_type = FnvHashMap::default();
        cu_to_global_type.insert(101, 1);
        cu_to_global_type.insert(105, 5);
        cu_to_global_type.insert(107, 7);

        let make_sp = |obj: Option<usize>, params: Vec<CuParam>| CuSubprog {
            name: Some("add_pair".to_string()),
            qual_name: "SOURCED_EFFECT_LIST::add_pair".to_string(),
            linkage_name: None,
            enclosing_type_off: None,
            containing_type_off: None,
            return_type_off: None,
            specification_off: None,
            abstract_origin_off: None,
            object_pointer_off: obj,
            low_pc: None,
            byte_size: None,
            vtable_slot_index: None,
            virtuality: 0,
            is_inline: false,
            is_decl: false,
            is_variadic: false,
            is_artificial: false,
            decl_file: None,
            decl_line: None,
            params,
            variables: Vec::new(),
            inlines: Vec::new(),
        };
        let mk_p =
            |name: Option<&str>, toff: usize, art: bool, die: usize, reg: Option<(i64, &str)>| {
                CuParam {
                    name: name.map(|s| s.to_string()),
                    type_off: Some(toff),
                    is_artificial: art,
                    die_off: die,
                    abstract_origin_off: None,
                    storage_kind: if reg.is_some() { "register" } else { "none" },
                    dwarf_reg: reg.map(|r| r.0),
                    reg_name: reg.map(|r| r.1.to_string()),
                    stack_offset: None,
                }
            };

        let decl = make_sp(
            None,
            vec![
                mk_p(None, 101, true, 10, None),
                mk_p(None, 105, false, 11, None),
            ],
        );
        let conc = make_sp(
            Some(20),
            vec![
                mk_p(Some("this"), 101, true, 20, Some((5, "RDI"))),
                mk_p(Some("pair"), 107, false, 21, Some((4, "RSI"))),
            ],
        );

        let aligned = align_concrete_params(
            &conc,
            Some(&decl),
            None,
            Some(20),
            &cu_to_global_type,
            &types,
        );
        assert_eq!(
            aligned.len(),
            2,
            "must not duplicate typedef-aliased reference parameter"
        );
        assert_eq!(
            aligned[0].concrete.and_then(|p| p.name.as_deref()),
            Some("this")
        );
        assert_eq!(
            aligned[1].concrete.and_then(|p| p.name.as_deref()),
            Some("pair")
        );
        assert_eq!(aligned[1].decl.map(|d| d.die_off), Some(11));
    }

    #[test]
    fn test_empirical_rdi_triviality_overrides_tuple_impl_base_to_int_sse() {
        // 12B `std::tuple<Pos(4B), uint(4B), float(4B)>` inheriting from `_Tuple_impl`
        // marked `is_non_trivial_for_calls = true`. After empirical RDI witness clears
        // the top-level tuple's `is_non_trivial_for_calls`, ABI classification must
        // recurse through `_Tuple_impl` and classify the tuple as `"int,sse"`.
        let mut tuple_impl = make_type(4, "struct", "std::_Tuple_impl<0>", Some(12), None, false);
        tuple_impl.is_non_trivial_for_calls = true;
        let mut tuple_t = make_type(
            5,
            "class",
            "std::tuple<Pos, uint, float>",
            Some(12),
            None,
            false,
        );
        tuple_t.is_non_trivial_for_calls = true;

        let mut types = vec![
            make_type(1, "primitive", "int", Some(4), None, false),
            make_type(2, "primitive", "unsigned int", Some(4), None, false),
            make_type(3, "primitive", "float", Some(4), None, false),
            tuple_impl,
            tuple_t,
        ];

        let mut raw_direct_members: FnvHashMap<i64, Vec<RawMemberSpec>> = FnvHashMap::default();
        raw_direct_members.insert(
            4,
            vec![
                make_member("pos", 1, 0, 4),
                make_member("id", 2, 4, 4),
                make_member("score", 3, 8, 4),
            ],
        );
        let mut raw_direct_inherits: RawDirectInheritsMap = FnvHashMap::default();
        raw_direct_inherits.insert(5, vec![(4, Some(0), None, false)]);

        let functions = vec![FunctionRow {
            function_id: 1,
            unit_id: 1,
            address: Some(0x183_c050),
            byte_size: Some(64),
            linkage_name: Some("_ZNK3FOO3barEv".to_string()),
            qualified_name: "FOO::bar".to_string(),
            containing_type_id: None,
            return_type_id: Some(5),
            vtable_slot_index: None,
            virtuality: 0,
            is_inline: false,
            is_declaration: false,
            is_variadic: false,
            has_object_pointer: true,
            is_sret: false,
            decl_file: None,
            decl_line: None,
        }];
        let mut func_param0_info: FnvHashMap<i64, (i64, i64)> = FnvHashMap::default();
        func_param0_info.insert(1, (5, 1)); // param[0] (`this`) in RDI => non-sret return

        apply_empirical_rdi_rsi_triviality(&mut types, &functions, &func_param0_info);
        assert!(!types[4].is_non_trivial_for_calls);
        assert_eq!(
            classify_sysv_abi_class(5, &types, &raw_direct_members, &raw_direct_inherits)
                .as_deref(),
            Some("int,sse"),
        );
    }

    #[test]
    fn test_cpp_qualified_leaf_and_itanium_member_linkage_matching() {
        assert_eq!(
            cpp_qualified_leaf("EMPIREBATTLE::BASE_SCENE_NODE<FOO::BAR>::~BASE_SCENE_NODE"),
            "~BASE_SCENE_NODE"
        );
        assert_eq!(
            cpp_qualified_leaf("NS::FOO<A::B>::~FOO<A::B>"),
            "~FOO<A::B>"
        );
        assert_eq!(cpp_qualified_leaf("FOO::getID1"), "getID1");

        let mut ztv_by_key = HashMap::new();
        ztv_by_key.insert("14SAFER_LISTENERI10UNIT_EVENTE".to_string(), 0usize);
        ztv_by_key.insert("5OUTERIiE".to_string(), 1usize);
        ztv_by_key.insert("5OUTERIiE5INNER".to_string(), 2usize);
        ztv_by_key.insert("3Foo".to_string(), 3usize);
        ztv_by_key.insert("Si".to_string(), 4usize);

        // Template destructor (including virtual-inheritance D2EPKv)
        assert_eq!(
            match_member_linkage_to_ztv_idx(
                "_ZN14SAFER_LISTENERI10UNIT_EVENTED2EPKv",
                Some("~SAFER_LISTENER"),
                true,
                false,
                &ztv_by_key,
            ),
            Some(0)
        );
        // Nested class vs outer template class
        assert_eq!(
            match_member_linkage_to_ztv_idx(
                "_ZN5OUTERIiE3fooEv",
                Some("foo"),
                false,
                false,
                &ztv_by_key,
            ),
            Some(1)
        );
        assert_eq!(
            match_member_linkage_to_ztv_idx(
                "_ZN5OUTERIiE5INNER3fooEv",
                Some("foo"),
                false,
                false,
                &ztv_by_key,
            ),
            Some(2)
        );
        // Repeated parameter identifier matching method name (`bar`)
        assert_eq!(
            match_member_linkage_to_ztv_idx(
                "_ZN3Foo3barEN2NS3barE",
                Some("bar"),
                false,
                false,
                &ztv_by_key,
            ),
            Some(3)
        );
        // Standard Itanium `std::basic_istream` compression (`Si`)
        assert_eq!(
            match_member_linkage_to_ztv_idx("_ZNSiD1Ev", Some("~basic_istream"), true, false, &ztv_by_key),
            Some(4)
        );
    }

    #[test]
    fn test_assign_canonical_vtables_enforces_1_to_1_and_skips_typedefs() {
        let mut types = vec![
            make_type(1, "class", "FOO<BAR<int> >", Some(16), None, true),
            make_type(2, "class", "FOO<BAR<int>>", Some(16), None, false),
            make_type(3, "typedef", "UNIT", None, Some(2), false),
            make_type(4, "class", "local::1::0x10::LocalCls", Some(8), None, false),
        ];
        let ztv_tmpl = ZtvSymbolInfo {
            symbol_name: "_ZTV3FOOI3BARIiEE".to_string(),
            vtable_address: 0x380_0018,
            slot_targets: vec![0x40_1000],
            secondary_vtables: Vec::new(),
        };
        let ztv_local = ZtvSymbolInfo {
            symbol_name: "_ZTVZ4funcvE8LocalCls".to_string(),
            vtable_address: 0x380_0110,
            slot_targets: vec![0x40_2000],
            secondary_vtables: Vec::new(),
        };
        let mut ztv_by_class = HashMap::new();
        ztv_by_class.insert("UNIT".to_string(), 0usize);
        let mut ztv_by_mangled_key = HashMap::new();
        ztv_by_mangled_key.insert("3FOOI3BARIiEE".to_string(), 0usize);

        let vtable_index = ElfVtableIndex {
            ztvs: vec![ztv_tmpl, ztv_local],
            ztv_by_class,
            ztv_by_mangled_key,
            ..ElfVtableIndex::default()
        };

        let functions = vec![FunctionRow {
            function_id: 1,
            unit_id: 1,
            address: Some(0x40_2000),
            byte_size: Some(16),
            linkage_name: Some("_ZZ4funcvEN8LocalClsD1Ev".to_string()),
            qualified_name: "local::1::0x10::LocalCls::~LocalCls".to_string(),
            containing_type_id: Some(4),
            return_type_id: None,
            vtable_slot_index: Some(0),
            virtuality: 1,
            is_inline: false,
            is_declaration: false,
            is_variadic: false,
            has_object_pointer: true,
            is_sret: false,
            decl_file: None,
            decl_line: None,
        }];
        let mut func_id_by_address = FnvHashMap::default();
        func_id_by_address.insert(0x40_2000, 1);

        let mut candidates = FnvHashMap::default();
        candidates.insert(1, 0usize);
        candidates.insert(2, 0usize);

        let ztv_by_tid = assign_canonical_vtables(
            &mut types,
            &functions,
            &FnvHashMap::default(),
            &FnvHashMap::default(),
            &FnvHashMap::default(),
            &func_id_by_address,
            &HashMap::new(),
            &vtable_index,
            candidates,
        );

        // Canonical non-declaration `tid = 2` wins over forward-decl `tid = 1` (1:1 vtable_address)
        assert_eq!(types[0].vtable_address, None);
        assert_eq!(types[1].vtable_address, Some(0x380_0018));
        // `typedef` (`tid = 3`) never receives a vtable_address even when name is in `ztv_by_class`
        assert_eq!(types[2].vtable_address, None);
        // Local class `_ZTVZ...` (`tid = 4`) recovered via unique concrete destructor slot fallback
        assert_eq!(types[3].vtable_address, Some(0x380_0110));
        assert_eq!(ztv_by_tid.len(), 2);
    }

    #[test]
    fn test_assign_canonical_vtables_unique_method_slot_requires_leaf_match() {
        let mut types = vec![
            make_type(1, "class", "local::7::0x20::VisitorCls", Some(16), None, false),
            make_type(2, "class", "NS::AbstractBase", Some(16), None, false),
        ];
        let ztv_visitor = ZtvSymbolInfo {
            symbol_name: "_ZTVZ4funcvE10VisitorCls".to_string(),
            vtable_address: 0x380_0210,
            slot_targets: vec![0x40_3000],
            secondary_vtables: Vec::new(),
        };
        let ztv_derived = ZtvSymbolInfo {
            symbol_name: "_ZTVN2NS11DerivedLeafE".to_string(),
            vtable_address: 0x380_0310,
            slot_targets: vec![0x40_4000],
            secondary_vtables: Vec::new(),
        };
        let vtable_index = ElfVtableIndex {
            ztvs: vec![ztv_visitor, ztv_derived],
            ..ElfVtableIndex::default()
        };
        let make_fn = |id: i64, addr: i64, qn: &str, ctid: i64| FunctionRow {
            function_id: id,
            unit_id: 1,
            address: Some(addr),
            byte_size: Some(16),
            linkage_name: None,
            qualified_name: qn.to_string(),
            containing_type_id: Some(ctid),
            return_type_id: None,
            vtable_slot_index: Some(0),
            virtuality: 1,
            is_inline: false,
            is_declaration: false,
            is_variadic: false,
            has_object_pointer: true,
            is_sret: false,
            decl_file: None,
            decl_line: None,
        };
        let functions = vec![
            make_fn(1, 0x40_3000, "local::7::0x20::VisitorCls::visit", 1),
            make_fn(2, 0x40_4000, "NS::AbstractBase::inherited_op", 2),
        ];
        let mut func_id_by_address = FnvHashMap::default();
        func_id_by_address.insert(0x40_3000, 1);
        func_id_by_address.insert(0x40_4000, 2);

        let ztv_by_tid = assign_canonical_vtables(
            &mut types,
            &functions,
            &FnvHashMap::default(),
            &FnvHashMap::default(),
            &FnvHashMap::default(),
            &func_id_by_address,
            &HashMap::new(),
            &vtable_index,
            FnvHashMap::default(),
        );

        // Local visitor binds cleanly via unique virtual method matching `10VisitorCls`
        assert_eq!(types[0].vtable_address, Some(0x380_0210));
        // Abstract base must NOT absorb `DerivedLeaf`'s vtable via an inherited slot
        assert_eq!(types[1].vtable_address, None);
        assert_eq!(ztv_by_tid.len(), 1);
    }

    #[test]
    fn test_primary_vtable_entries_recover_dtors_from_ztv_and_backfill_linkage() {
        assert!(is_destructor_leaf("~CONTROLLER"));
        assert!(is_destructor_leaf("NS::CONTROLLER::~CONTROLLER"));
        assert!(!is_destructor_leaf("NS::CONTROLLER::p_disable"));

        assert!(is_itanium_deleting_dtor_sym("_ZN2NS10CONTROLLERD0Ev"));
        assert!(is_itanium_deleting_dtor_sym("_ZZ4funcvEN5LocalD0E_0v"));
        assert!(!is_itanium_deleting_dtor_sym("_ZN2NS10CONTROLLERD1Ev"));
        assert!(!is_itanium_deleting_dtor_sym("_ZN2NS10CONTROLLERD2Ev"));
        assert!(!is_itanium_deleting_dtor_sym("_ZN2NS10CONTROLLER9p_disableEv"));

        let types = vec![make_type(1, "class", "NS::Derived", Some(16), None, false)];
        let make_fn = |id: i64, addr: i64, ln: Option<&str>, qn: &str| FunctionRow {
            function_id: id,
            unit_id: 1,
            address: Some(addr),
            byte_size: Some(16),
            linkage_name: ln.map(str::to_string),
            qualified_name: qn.to_string(),
            containing_type_id: Some(1),
            return_type_id: None,
            vtable_slot_index: None,
            virtuality: 1,
            is_inline: false,
            is_declaration: false,
            is_variadic: false,
            has_object_pointer: true,
            is_sret: false,
            decl_file: None,
            decl_line: None,
        };
        let mut functions = vec![
            make_fn(
                1,
                0x40_1000,
                Some("_ZN2NS4Base9p_disableEv"),
                "NS::Base::p_disable",
            ),
            make_fn(2, 0x40_1010, None, "NS::Derived::operator()"),
            make_fn(3, 0x40_1020, None, "NS::Derived::~Derived"),
            make_fn(4, 0x40_1030, None, "NS::Derived::~Derived"),
        ];
        let mut parameters = Vec::new();
        let mut func_id_by_linkage = HashMap::new();
        func_id_by_linkage.insert("_ZN2NS4Base9p_disableEv".to_string(), 1);
        let mut func_id_by_address = FnvHashMap::default();
        func_id_by_address.insert(0x40_1000, 1);
        func_id_by_address.insert(0x40_1010, 2);
        func_id_by_address.insert(0x40_1020, 3);
        func_id_by_address.insert(0x40_1030, 4);

        let mut func_sym_by_addr = HashMap::new();
        func_sym_by_addr.insert(0x40_1000, "_ZN2NS4Base9p_disableEv".to_string());
        func_sym_by_addr.insert(0x40_1010, "_ZNK2NS7DerivedclEv".to_string());
        func_sym_by_addr.insert(0x40_1020, "_ZN2NS7DerivedD2Ev".to_string());
        func_sym_by_addr.insert(0x40_1030, "_ZN2NS7DerivedD0Ev".to_string());

        let ztv = ZtvSymbolInfo {
            symbol_name: "_ZTVN2NS7DerivedE".to_string(),
            vtable_address: 0x60_0010,
            slot_targets: vec![0x40_1000, 0x40_1010, 0x40_1020, 0x40_1030],
            secondary_vtables: Vec::new(),
        };
        let vtable_index = ElfVtableIndex {
            func_sym_by_addr,
            ..ElfVtableIndex::default()
        };

        let decl_slots = vec![
            RawVtableDecl {
                slot_index: 0,
                method_name: "p_disable".to_string(),
                linkage_name: Some("_ZN2NS4Base9p_disableEv".to_string()),
                is_pure_virtual: false,
                declaring_class_tid: 1,
                unit_id: 1,
                qualified_name: "NS::Base::p_disable".to_string(),
                return_type_id: None,
                virtuality: 1,
                is_inline: false,
                is_variadic: false,
                has_object_pointer: true,
                decl_file: None,
                decl_line: None,
                params: Vec::new(),
            },
            RawVtableDecl {
                slot_index: 1,
                method_name: "operator()".to_string(),
                linkage_name: None,
                is_pure_virtual: false,
                declaring_class_tid: 1,
                unit_id: 1,
                qualified_name: "NS::Derived::operator()".to_string(),
                return_type_id: None,
                virtuality: 1,
                is_inline: false,
                is_variadic: false,
                has_object_pointer: true,
                decl_file: None,
                decl_line: None,
                params: Vec::new(),
            },
        ];

        let mut decl_func_id_by_slot = FnvHashMap::default();
        let mut next_function_id = 5;
        let rows = build_primary_vtable_entries(
            1,
            Some(&ztv),
            None,
            decl_slots,
            &vtable_index,
            &func_id_by_linkage,
            &func_id_by_address,
            &mut decl_func_id_by_slot,
            &mut next_function_id,
            &types,
            &mut functions,
            &mut parameters,
        );

        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].method_name, "p_disable");
        assert_eq!(rows[0].linkage_name.as_deref(), Some("_ZN2NS4Base9p_disableEv"));
        assert_eq!(rows[1].method_name, "operator()");
        assert_eq!(rows[1].linkage_name.as_deref(), Some("_ZNK2NS7DerivedclEv"));
        assert_eq!(rows[2].method_name, "NS::Derived::~Derived");
        assert_eq!(rows[2].linkage_name.as_deref(), Some("_ZN2NS7DerivedD2Ev"));
        assert_eq!(rows[3].method_name, "NS::Derived::~Derived_deleting");
        assert_eq!(rows[3].linkage_name.as_deref(), Some("_ZN2NS7DerivedD0Ev"));
    }

    fn make_cu_type(
        kind: &'static str,
        qual_name: &str,
        byte_size: Option<i64>,
        target_off: Option<usize>,
        array_count: Option<i64>,
        is_decl: bool,
    ) -> CuType {
        CuType {
            kind,
            name: Some(qual_name.to_string()),
            qual_name: qual_name.to_string(),
            byte_size,
            target_off,
            array_count,
            containing_off: None,
            is_decl,
            has_virtual_method: false,
            has_destructor: false,
            has_virtual_dtor: false,
            members: Vec::new(),
            inherits: Vec::new(),
            enumerators: Vec::new(),
            virtual_methods: Vec::new(),
            static_member_linkages: Vec::new(),
        }
    }

    #[test]
    fn test_intern_typedef_upgrades_anon_decl_and_unbounded_array_uses_elf_size() {
        let mut named_ids: HashMap<&'static str, HashMap<String, i64>> = HashMap::new();
        let mut structural_ids: StructuralTypeIdMap = FnvHashMap::default();
        let mut types_out = vec![make_type(1, "primitive", "void", Some(0), None, false)];
        named_ids
            .entry("primitive")
            .or_default()
            .insert("void".to_string(), 1);

        // CU 6: typedef Lunar<Vec>::RegType -> anon::6::0x100 (forward declaration, no size)
        let mut cu6_types: FnvHashMap<usize, CuType> = FnvHashMap::default();
        cu6_types.insert(0x100, make_cu_type("struct", "anon::6::0x100", None, None, None, true));
        cu6_types.insert(
            0x110,
            make_cu_type("typedef", "Lunar<Vec>::RegType", None, Some(0x100), None, false),
        );
        cu6_types.insert(
            0x120,
            make_cu_type("array", "array::unit6::0x120", None, Some(0x110), None, false),
        );
        let mut cu6_to_global: FnvHashMap<usize, i64> = FnvHashMap::default();
        {
            let mut ctx = InternCuTypeCtx {
                cu_types: &cu6_types,
                cu_to_global: &mut cu6_to_global,
                named_ids: &mut named_ids,
                structural_ids: &mut structural_ids,
                types_out: &mut types_out,
            };
            intern_cu_type(&mut ctx, 0x120, 0);
        }
        let reg_tid = cu6_to_global[&0x110];
        let arr_tid = cu6_to_global[&0x120];
        let old_anon_tid = types_out[(reg_tid - 1) as usize].target_type_id.expect("anon target");
        assert!(types_out[(old_anon_tid - 1) as usize].is_declaration);

        // Before CU 13 definition arrives, BUG-02 guard must refuse to divide by fallback 1B.
        let mut vtable_index = ElfVtableIndex::default();
        vtable_index
            .data_sym_by_name
            .insert("_ZN3Vec7methodsE".to_string(), 0x4bf_61c0);
        vtable_index
            .data_sym_size_by_name_addr
            .insert(("_ZN3Vec7methodsE".to_string(), 0x4bf_61c0), 288);
        assert_eq!(
            resolve_unbounded_array_global_type(
                &mut types_out,
                &mut structural_ids,
                &vtable_index,
                0x4bf_61c0,
                Some("_ZN3Vec7methodsE"),
                arr_tid,
            ),
            arr_tid
        );

        // CU 13: same typedef name now points to concrete 24-byte anon::13::0x200.
        let mut cu13_types: FnvHashMap<usize, CuType> = FnvHashMap::default();
        cu13_types.insert(
            0x200,
            make_cu_type("struct", "anon::13::0x200", Some(24), None, None, false),
        );
        cu13_types.insert(
            0x210,
            make_cu_type("typedef", "Lunar<Vec>::RegType", None, Some(0x200), None, false),
        );
        let mut cu13_to_global: FnvHashMap<usize, i64> = FnvHashMap::default();
        {
            let mut ctx = InternCuTypeCtx {
                cu_types: &cu13_types,
                cu_to_global: &mut cu13_to_global,
                named_ids: &mut named_ids,
                structural_ids: &mut structural_ids,
                types_out: &mut types_out,
            };
            // Pre-intern 0x200 first to prove hash-order independence.
            intern_cu_type(&mut ctx, 0x200, 0);
            intern_cu_type(&mut ctx, 0x210, 0);
        }
        assert_eq!(cu13_to_global[&0x210], reg_tid);
        let new_anon_tid = types_out[(reg_tid - 1) as usize].target_type_id.expect("upgraded target");
        assert_ne!(new_anon_tid, old_anon_tid);
        assert!(!types_out[(new_anon_tid - 1) as usize].is_declaration);
        assert_eq!(types_out[(new_anon_tid - 1) as usize].byte_size, Some(24));

        // Now ELF st_size=288 cleanly derives 12 * 24B = 288B.
        let sized_tid = resolve_unbounded_array_global_type(
            &mut types_out,
            &mut structural_ids,
            &vtable_index,
            0x4bf_61c0,
            Some("_ZN3Vec7methodsE"),
            arr_tid,
        );
        assert_ne!(sized_tid, arr_tid);
        assert_eq!(types_out[(sized_tid - 1) as usize].array_count, Some(12));
        assert_eq!(type_byte_size_val(&types_out, sized_tid), 288);

        // Non-divisible ELF size leaves the original type untouched.
        vtable_index
            .data_sym_size_by_name_addr
            .insert(("_ZN3Vec7methodsE".to_string(), 0x4bf_61c0), 290);
        assert_eq!(
            resolve_unbounded_array_global_type(
                &mut types_out,
                &mut structural_ids,
                &vtable_index,
                0x4bf_61c0,
                Some("_ZN3Vec7methodsE"),
                arr_tid,
            ),
            arr_tid
        );
    }

    #[test]
    fn test_is_reference_global_type_unwraps_typedef_and_qualifiers() {
        let types = vec![
            make_type(1, "primitive", "unsigned int", Some(4), None, false),
            make_type(2, "reference", "unsigned int &", Some(8), Some(1), false),
            make_type(3, "typedef", "RefAlias", None, Some(2), false),
            make_type(4, "const", "const RefAlias", None, Some(3), false),
            make_type(5, "pointer", "unsigned int *", Some(8), Some(1), false),
            make_type(6, "rvalue_reference", "unsigned int &&", Some(8), Some(1), false),
        ];
        assert!(!is_reference_global_type(&types, 1));
        assert!(is_reference_global_type(&types, 2));
        assert!(is_reference_global_type(&types, 3));
        assert!(is_reference_global_type(&types, 4));
        assert!(!is_reference_global_type(&types, 5));
        assert!(is_reference_global_type(&types, 6));
    }

    #[test]
    fn test_unspecified_decltype_nullptr_gets_pointer_size() {
        use gimli::write::{AttributeValue, DwarfUnit, EndianVec, Sections};

        let enc = gimli::Encoding {
            format: gimli::Format::Dwarf32,
            version: 4,
            address_size: 8,
        };
        let mut wunit = DwarfUnit::new(enc);
        let root = wunit.unit.root();
        let np_id = wunit.unit.add(root, gimli::DW_TAG_unspecified_type);
        wunit.unit.get_mut(np_id).set(
            gimli::DW_AT_name,
            AttributeValue::String(b"decltype(nullptr)".to_vec()),
        );

        let mut sections = Sections::new(EndianVec::new(gimli::LittleEndian));
        wunit.write(&mut sections).expect("write DWARF unit");
        let dwarf = gimli::Dwarf::load(|id| {
            let bytes = sections.get(id).map(|s| s.slice()).unwrap_or(&[]);
            Ok::<_, gimli::Error>(gimli::EndianSlice::new(bytes, gimli::RunTimeEndian::Little))
        })
        .expect("load DWARF sections");
        let mut headers = dwarf.units();
        let header = headers.next().expect("unit").expect("header");
        let unit = dwarf.unit(header).expect("parse unit");
        let unit_ref = unit.unit_ref(&dwarf);
        let mut tree = unit_ref.entries_tree(None).expect("tree");
        let cu_root = tree.root().expect("root");

        let mut ns_stack = Vec::new();
        let mut cu_types = FnvHashMap::default();
        let mut cu_subprogs = FnvHashMap::default();
        let mut cu_global_decls = FnvHashMap::default();
        let mut cu_globals = Vec::new();
        let eh_cfa = EhCfaIndex {
            entries: Vec::new(),
        };
        walk_cu_node(
            1,
            &unit_ref,
            cu_root,
            &mut ns_stack,
            None,
            false,
            &eh_cfa,
            &mut cu_types,
            &mut cu_subprogs,
            &mut cu_global_decls,
            &mut cu_globals,
        );

        let np = cu_types
            .values()
            .find(|t| t.qual_name == "decltype(nullptr)")
            .expect("decltype(nullptr) parsed");
        assert_eq!(np.kind, "primitive");
        assert_eq!(np.byte_size, Some(8));
    }

    #[test]
    fn test_infer_no_ztv_dtor_slots_primary_ztv_gap_and_dtor_only() {
        assert!(is_itanium_dtor_sym("_ZN2NS7DerivedD1Ev"));
        assert!(is_itanium_dtor_sym("_ZN2NS7DerivedD2Ev"));
        assert!(is_itanium_dtor_sym("_ZN2NS7DerivedD0Ev"));
        assert!(is_itanium_dtor_sym("_ZZ4funcvEN5LocalD2E_1v"));
        assert!(!is_itanium_dtor_sym("_ZN2NS7Derived3fooEv"));

        let types = vec![
            make_type(1, "class", "NS::TickBase", Some(8), None, false),
            make_type(2, "class", "NS::TickConcrete", Some(16), None, false),
            make_type(3, "class", "NS::DtorOnly<A::B>", Some(8), None, false),
            make_type(4, "class", "NS::SecondaryIface", Some(8), None, false),
            make_type(5, "class", "NS::TailDtorIface", Some(8), None, false),
        ];
        let mut raw_direct_inherits: RawDirectInheritsMap = FnvHashMap::default();
        raw_direct_inherits.insert(2, vec![(1, Some(0), None, false)]);
        let mut primary_children: FnvHashMap<i64, Vec<i64>> = FnvHashMap::default();
        primary_children.insert(1, vec![2]);

        let mut func_sym_by_addr = HashMap::new();
        func_sym_by_addr.insert(0x40_1000, "_ZN2NS12TickConcrete8get_tickEv".to_string());
        func_sym_by_addr.insert(0x40_1010, "_ZN2NS12TickConcreteD1Ev".to_string());
        func_sym_by_addr.insert(0x40_1020, "_ZN2NS12TickConcreteD0Ev".to_string());
        func_sym_by_addr.insert(0x40_1030, "_ZN2NS12TickConcrete5resetEv".to_string());
        let ztv_concrete = ZtvSymbolInfo {
            symbol_name: "_ZTVN2NS12TickConcreteE".to_string(),
            vtable_address: 0x60_0010,
            slot_targets: vec![0x40_1000, 0x40_1010, 0x40_1020, 0x40_1030],
            secondary_vtables: Vec::new(),
        };
        let vtable_index = ElfVtableIndex {
            func_sym_by_addr,
            ..ElfVtableIndex::default()
        };
        let mut ztv_by_tid: FnvHashMap<i64, &ZtvSymbolInfo> = FnvHashMap::default();
        ztv_by_tid.insert(2, &ztv_concrete);

        let make_decl = |tid: i64, slot: i64, name: &str| RawVtableDecl {
            slot_index: slot,
            method_name: name.to_string(),
            linkage_name: None,
            is_pure_virtual: true,
            declaring_class_tid: tid,
            unit_id: 1,
            qualified_name: format!("NS::{name}"),
            return_type_id: None,
            virtuality: 2,
            is_inline: false,
            is_variadic: false,
            has_object_pointer: true,
            decl_file: None,
            decl_line: None,
            params: Vec::new(),
        };

        // 1. Mid-vtable destructor [1, 2] proven by primary-derived `_ZTV`
        let tick_decls = vec![make_decl(1, 0, "get_tick"), make_decl(1, 3, "reset")];
        let tick_pair = infer_no_ztv_dtor_slots(
            1,
            &tick_decls,
            &types,
            &raw_direct_inherits,
            &primary_children,
            &ztv_by_tid,
            &vtable_index,
        );
        assert_eq!(tick_pair, Some((1, 2)));

        // Synthesizing into build_primary_vtable_entries yields complete + deleting pair
        let mut decl_func_id_by_slot = FnvHashMap::default();
        let mut next_function_id = 1;
        let mut functions = Vec::new();
        let mut parameters = Vec::new();
        let tick_rows = build_primary_vtable_entries(
            1,
            None,
            tick_pair,
            tick_decls,
            &vtable_index,
            &HashMap::new(),
            &FnvHashMap::default(),
            &mut decl_func_id_by_slot,
            &mut next_function_id,
            &types,
            &mut functions,
            &mut parameters,
        );
        assert_eq!(tick_rows.len(), 4);
        assert_eq!(tick_rows[0].slot_index, 0);
        assert_eq!(tick_rows[1].slot_index, 1);
        assert_eq!(tick_rows[1].method_name, "NS::TickBase::~TickBase");
        assert_eq!(tick_rows[2].slot_index, 2);
        assert_eq!(tick_rows[2].method_name, "NS::TickBase::~TickBase_deleting");
        assert_eq!(tick_rows[3].slot_index, 3);

        // 2. Destructor-only template interface (empty decl_slots, no `_ZTV`) -> (0, 1) with clean template leaf
        let dtor_only_pair = infer_no_ztv_dtor_slots(
            3,
            &[],
            &types,
            &raw_direct_inherits,
            &primary_children,
            &ztv_by_tid,
            &vtable_index,
        );
        assert_eq!(dtor_only_pair, Some((0, 1)));
        let dtor_only_rows = build_primary_vtable_entries(
            3,
            None,
            dtor_only_pair,
            Vec::new(),
            &vtable_index,
            &HashMap::new(),
            &FnvHashMap::default(),
            &mut decl_func_id_by_slot,
            &mut next_function_id,
            &types,
            &mut functions,
            &mut parameters,
        );
        assert_eq!(dtor_only_rows.len(), 2);
        assert_eq!(dtor_only_rows[0].method_name, "NS::DtorOnly<A::B>::~DtorOnly");
        assert_eq!(
            dtor_only_rows[1].method_name,
            "NS::DtorOnly<A::B>::~DtorOnly_deleting"
        );

        // 3. Secondary-only interface with [0, 1] gap and no primary `_ZTV` -> (0, 1)
        let sec_decls = vec![make_decl(4, 2, "on_event"), make_decl(4, 3, "on_close")];
        assert_eq!(
            infer_no_ztv_dtor_slots(
                4,
                &sec_decls,
                &types,
                &raw_direct_inherits,
                &primary_children,
                &ztv_by_tid,
                &vtable_index,
            ),
            Some((0, 1))
        );

        // 4. Contiguous non-dtor slots [0, 1] with no `_ZTV` -> tail (2, 3)
        let tail_decls = vec![make_decl(5, 0, "open"), make_decl(5, 1, "close")];
        assert_eq!(
            infer_no_ztv_dtor_slots(
                5,
                &tail_decls,
                &types,
                &raw_direct_inherits,
                &primary_children,
                &ztv_by_tid,
                &vtable_index,
            ),
            Some((2, 3))
        );
    }
}
