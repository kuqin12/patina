use patina::MemoryRange;
use patina::management_mode::supervisor::MM_SUPERVISOR_HOB_MEMORY_ALLOC_MODULE_GUID;
use patina::pi::hob::{Hob, PhaseHandoffInformationTable};
use patina::standard::efi;
use patina::standard::efi::Status;
use patina::{SIZE_1GB, SIZE_2MB, SIZE_4KB};
use patina_internal_cpu::{save_state::SMRAM_SAVE_STATE_MAP_SIZE, x64::DescriptorTablePointer};

use zerocopy::FromBytes;

use crate::intrinsics::read_cr3;
use crate::state::init_state;
use crate::user_access_guard::with_user_access;
use crate::{
    MmSupervisorCore,
    intrinsics::{cpuid_physical_address_bits, read_idtr},
    state::security_state,
};

use crate::mmcore::smi_idt_patch::{
    FIXUP32_GDTR, FIXUP32_STACK_CPL0, MmiEntryFixups, SMM_HANDLER_OFFSET, locate_mmi_entry,
};

const MAX_PTE_1G: usize = 300;
const MAX_PTE_2M: usize = 500;
const MAX_PTE_4K: usize = 1000;
const MAX_PDE: usize = 20;
const MAX_IMG_DATA: usize = 25;
const MAX_BUFF_CORE_COUNT: usize = 8;
const MAX_UNBLOCKED_REGION: usize = 20;

enum MmPageAuditRequestType {
    MmPageAuditTableEntry = 1,
    MmPageAuditPdeEntry,
    MmPageAuditMiscData,
    MmPageAuditClearData,
    MmPageAuditMmiEntry,
    MmPageAuditUnblockRegion,
    MmPageAuditGuardPage,
}

impl MmPageAuditRequestType {
    fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(MmPageAuditRequestType::MmPageAuditTableEntry),
            2 => Some(MmPageAuditRequestType::MmPageAuditPdeEntry),
            3 => Some(MmPageAuditRequestType::MmPageAuditMiscData),
            4 => Some(MmPageAuditRequestType::MmPageAuditClearData),
            5 => Some(MmPageAuditRequestType::MmPageAuditMmiEntry),
            6 => Some(MmPageAuditRequestType::MmPageAuditUnblockRegion),
            7 => Some(MmPageAuditRequestType::MmPageAuditGuardPage),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, zerocopy_derive::FromBytes)]
#[repr(C, packed)]
pub struct MmPageAuditCommHeader {
    /// Signature to identify the request ('MSUP' as little-endian).
    pub request_type: u64,
    /// Revision of the request protocol.
    pub request_index: u64,
}

impl MmPageAuditCommHeader {
    /// Size of the header in bytes.
    pub const SIZE: usize = core::mem::size_of::<Self>();

    /// Reads a header from a byte slice.
    ///
    /// Returns `None` if the slice is too small.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Self::read_from_bytes(bytes.get(..Self::SIZE)?).ok()
    }
}

#[derive(Debug, Clone, Copy, zerocopy_derive::FromBytes)]
#[repr(C, packed)]
pub struct MmPageAuditTableEntryCommBuffer {
    /// Array of 1GB page table entries.
    pub pte_1g: [u64; MAX_PTE_1G],
    /// Revision of the request protocol.
    pub pte_2m: [u64; MAX_PTE_2M],
    /// The specific request type (see [`RequestType`] enum).
    pub pte_4k: [u64; MAX_PTE_4K],
    /// Count of 1GB page table entries.
    pub pte_1g_cnt: u64,
    /// Count of 2MB page table entries.
    pub pte_2m_cnt: u64,
    /// Count of 4KB page table entries.
    pub pte_4k_cnt: u64,
    /// Flag to indicate if there are more entries to be processed.
    pub has_more: u8,
}

impl MmPageAuditTableEntryCommBuffer {
    /// Size of the header in bytes.
    pub const SIZE: usize = core::mem::size_of::<Self>();

    /// Reads a header from a byte slice.
    ///
    /// Returns `None` if the slice is too small.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Self::read_from_bytes(bytes.get(..Self::SIZE)?).ok()
    }

    pub fn as_bytes(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts((self as *const Self) as *const u8, Self::SIZE) }
    }
}

#[derive(Debug, Clone, Copy, zerocopy_derive::FromBytes)]
#[repr(C, packed)]
pub struct MmPageAuditGuardEntryCommBuffer {
    /// Array of guard page addresses.
    pub guard_page: [u64; 100],
    /// Count of guard pages.
    pub guard_page_cnt: u64,
    /// Flag to indicate if there are more entries to be processed.
    pub has_more: u8,
}

#[derive(Debug, Clone, Copy, zerocopy_derive::FromBytes)]
#[repr(C, packed)]
pub struct MmPageAuditPdeEntryCommBuffer {
    /// Array of PDE entries.
    pub pde: [u64; MAX_PDE],
    /// Count of PDE entries.
    pub pde_cnt: u64,
    /// Flag to indicate if there are more entries to be processed.
    pub has_more: u8,
}

impl MmPageAuditPdeEntryCommBuffer {
    /// Size of the header in bytes.
    pub const SIZE: usize = core::mem::size_of::<Self>();

    /// Reads a header from a byte slice.
    ///
    /// Returns `None` if the slice is too small.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Self::read_from_bytes(bytes.get(..Self::SIZE)?).ok()
    }

    pub fn as_bytes(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts((self as *const Self) as *const u8, Self::SIZE) }
    }
}
#[derive(Debug, Clone, Copy, zerocopy_derive::FromBytes)]
#[repr(C, packed)]
pub struct ImageStruct {
    /// Image base address.
    pub image_base: u64,
    /// Size of the image.
    pub image_size: u64,
    /// GUID of the image. This is intentionally stored as a byte array to use with zerocopy.
    pub image_guid: [u8; 16],
    /// Name of the image.
    pub image_name: [u8; 100],
}

#[derive(Debug, Clone, Copy, zerocopy_derive::FromBytes)]
#[repr(C, packed)]
pub struct MmPageAuditMiscDataCommBuffer {
    /// Maximum bit width supported by the system.
    pub max_bit_width: u8,
    /// IDTr hidden value.
    pub idtr: DescriptorTablePointer,
    /// Array of loaded images in the system.
    pub mm_images: [ImageStruct; MAX_IMG_DATA],
    /// Number of loaded images in the system.
    pub mm_images_cnt: u64,
    /// Supervisor stack base address.
    pub supervisor_stack_base: u64,
    /// Supervisor stack size.
    pub supervisor_stack_size: u64,
    /// User stack base address.
    pub user_stack_base: u64,
    /// User stack size.
    pub user_stack_size: u64,
    /// Supervisor communication buffer base address.
    pub supervisor_comm_buffer_base: u64,
    /// Supervisor communication buffer size.
    pub supervisor_comm_buffer_size: u64,
    /// User communication buffer base address.
    pub user_comm_buffer_base: u64,
    /// User communication buffer size.
    pub user_comm_buffer_size: u64,
    /// Flag to indicate if there are more entries to be processed.
    pub has_more: u8,
}

impl MmPageAuditMiscDataCommBuffer {
    /// Size of the structure in bytes.
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Self::read_from_bytes(bytes.get(..Self::SIZE)?).ok()
    }

    /// Returns a byte slice representation of the structure.
    pub fn as_bytes(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts((self as *const Self) as *const u8, Self::SIZE) }
    }
}

#[derive(Debug, Clone, Copy, zerocopy_derive::FromBytes)]
#[repr(C, packed)]
pub struct MmPageAuditMmiEntryCommBuffer {
    /// GDTR for each core.
    pub gdtr: [DescriptorTablePointer; MAX_BUFF_CORE_COUNT],
    /// Size of the image.
    pub mmi_entry_base: [u64; MAX_BUFF_CORE_COUNT],
    /// GUID of the image.
    pub mmi_save_state_base: [u64; MAX_BUFF_CORE_COUNT],
    /// Name of the image.
    pub mmi_entry_size: u64,
    /// Size of the MMI save state.
    pub mmi_save_state_size: u64,
    /// MMI entry count
    pub mmi_entry_count: u64,
    /// Flag to indicate if there are more MMI entries to be processed.
    pub has_more: u8,
}

impl MmPageAuditMmiEntryCommBuffer {
    /// Size of the structure in bytes.
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Self::read_from_bytes(bytes.get(..Self::SIZE)?).ok()
    }

    /// Returns a byte slice representation of the structure.
    pub fn as_bytes(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts((self as *const Self) as *const u8, Self::SIZE) }
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, zerocopy_derive::FromBytes)]
pub struct MemoryDescriptorInternal {
    pub r#type: u32,
    pub reserved: u32, // this is to guarantee the structure during serialization
    pub physical_start: u64,
    pub virtual_start: u64,
    pub number_of_pages: u64,
    pub attribute: u64,
}

#[derive(Debug, Clone, Copy, zerocopy_derive::FromBytes)]
#[repr(C, packed)]
pub struct MmSupervisorUnblockMemoryParamsInternal {
    /// Memory descriptor identifying the region to unblock.
    pub memory_descriptor: MemoryDescriptorInternal,
    /// GUID identifying the requesting driver/module.
    pub identifier_guid: [u8; 16],
}

#[derive(Debug, Clone, Copy, zerocopy_derive::FromBytes)]
#[repr(C, packed)]
pub struct MmPageAuditUnblockRegionCommBuffer {
    /// Image base address.
    pub unblocked_regions: [MmSupervisorUnblockMemoryParamsInternal; MAX_UNBLOCKED_REGION],
    /// Size of the image.
    pub unblocked_region_count: u64,
    /// Flag to indicate if there are more MMI entries to be processed.
    pub has_more: u8,
}

impl MmPageAuditUnblockRegionCommBuffer {
    /// Size of the structure in bytes.
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Self::read_from_bytes(bytes.get(..Self::SIZE)?).ok()
    }

    /// Returns a byte slice representation of the structure.
    pub fn as_bytes(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts((self as *const Self) as *const u8, Self::SIZE) }
    }
}

#[derive(Clone, Copy)]
#[repr(C, packed)]
pub union MmPageAuditData {
    pub table_entry: MmPageAuditTableEntryCommBuffer,
    pub pde_entry: MmPageAuditPdeEntryCommBuffer,
    pub misc_data: MmPageAuditMiscDataCommBuffer,
    pub mmi_entry: MmPageAuditMmiEntryCommBuffer,
    pub unblocked_regions: MmPageAuditUnblockRegionCommBuffer,
    pub guard_pages: MmPageAuditGuardEntryCommBuffer,
}

#[derive(Clone, Copy)]
#[repr(C, packed)]
pub struct MmPageAuditUnifiedCommBuffer {
    /// Image base address.
    pub header: MmPageAuditCommHeader,
    /// Flag to indicate if there are more MMI entries to be processed.
    pub data: MmPageAuditData,
}

impl MmPageAuditUnifiedCommBuffer {
    /// Size of the header in bytes.
    pub const SIZE: usize = core::mem::size_of::<Self>();
}

fn handle_table_entry(index: u64, table_entry: &mut MmPageAuditTableEntryCommBuffer) -> (bool, u64, u64, u64) {
    // Implement table entry handling logic here
    // Get page table instance
    let mut page_table = security_state().lock_page_table();
    let Some(page_table) = page_table.as_mut() else {
        log::error!("UNBLOCK_MEM: page table not initialized");
        return (false, 0, 0, 0);
    };

    // Iterate over all mapped regions in the page table and add them to the builder.
    // For now, we play dumb by always iterating from the beginning and skip the first index * count of entries
    let mut idx_1g = 0;
    let mut idx_2m = 0;
    let mut idx_4k = 0;
    let mut has_more = false;
    for page_item in page_table.iter_raw_entries(None) {
        if !page_item.is_leaf {
            // This is not for us
            continue;
        }

        if page_item.entry_size == SIZE_1GB as u64 {
            if idx_1g < index * MAX_PTE_1G as u64 {
                idx_1g += 1;
                continue;
            } else if idx_1g >= index * MAX_PTE_1G as u64 + MAX_PTE_1G as u64 {
                has_more = true;
                continue;
            }
            // Handle 1G region
            table_entry.pte_1g[(idx_1g - index * MAX_PTE_1G as u64) as usize] = page_item.entry_ptr_address;
            idx_1g += 1;
        } else if page_item.entry_size == SIZE_2MB as u64 {
            if idx_2m < index * MAX_PTE_2M as u64 {
                idx_2m += 1;
                continue;
            } else if idx_2m >= index * MAX_PTE_2M as u64 + MAX_PTE_2M as u64 {
                has_more = true;
                continue;
            }
            // Handle 2M region
            table_entry.pte_2m[(idx_2m - index * MAX_PTE_2M as u64) as usize] = page_item.entry_ptr_address;
            idx_2m += 1;
        } else if page_item.entry_size == SIZE_4KB as u64 {
            if idx_4k < index * MAX_PTE_4K as u64 {
                idx_4k += 1;
                continue;
            } else if idx_4k >= index * MAX_PTE_4K as u64 + MAX_PTE_4K as u64 {
                has_more = true;
                continue;
            }
            // Handle 4K region
            table_entry.pte_4k[(idx_4k - index * MAX_PTE_4K as u64) as usize] = page_item.entry_ptr_address;
            idx_4k += 1;
        }
    }

    idx_1g = if idx_1g > index * MAX_PTE_1G as u64 { idx_1g - index * MAX_PTE_1G as u64 } else { 0 };
    idx_2m = if idx_2m > index * MAX_PTE_2M as u64 { idx_2m - index * MAX_PTE_2M as u64 } else { 0 };
    idx_4k = if idx_4k > index * MAX_PTE_4K as u64 { idx_4k - index * MAX_PTE_4K as u64 } else { 0 };
    // the flag and the populated counts for each page size
    (has_more, idx_1g, idx_2m, idx_4k)
}

fn handle_pde_entry(index: u64, pde_entry: &mut MmPageAuditPdeEntryCommBuffer) -> (bool, u64) {
    // Implement table entry handling logic here
    // Get page table instance
    let mut page_table = security_state().lock_page_table();
    let Some(page_table) = page_table.as_mut() else {
        log::error!("UNBLOCK_MEM: page table not initialized");
        return (false, 0);
    };

    // Iterate over all mapped regions in the page table and add them to the builder.
    // For now, we play dumb by always iterating from the beginning and skip the first index * count of entries
    let mut idx_pde = 0;
    let mut has_more = false;
    for page_item in page_table.iter_raw_entries(None) {
        if page_item.is_leaf {
            // This is not for us
            continue;
        }

        if idx_pde < index * MAX_PDE as u64 {
            idx_pde += 1;
            continue;
        } else if idx_pde >= index * MAX_PDE as u64 + MAX_PDE as u64 {
            has_more = true;
            continue;
        }
        pde_entry.pde[(idx_pde - index * MAX_PDE as u64) as usize] = page_item.entry_ptr_address;
        idx_pde += 1;
    }

    // If we are done with the PDE entries, we just append another CR3 here
    if !has_more {
        if idx_pde < index * MAX_PDE as u64 + MAX_PDE as u64 {
            let idx_pde_offset = if idx_pde > index * MAX_PDE as u64 { idx_pde - index * MAX_PDE as u64 } else { 0 };
            // The CR3 value needs to be masked to get the physical address of the page table
            pde_entry.pde[idx_pde_offset as usize] = read_cr3() & 0x000F_FFFF_FFFF_F000;
            idx_pde += 1;
        } else {
            // already full, need to do this in another PDE entry batch
            has_more = true;
        }
    }

    idx_pde = if idx_pde > index * MAX_PDE as u64 { idx_pde - index * MAX_PDE as u64 } else { 0 };
    (has_more, idx_pde)
}

fn handle_img_data(index: u64, misc_data: &mut MmPageAuditMiscDataCommBuffer, hobs: Hob<'_>) -> (bool, u64) {
    let mut idx_img = 0;
    let mut has_more = false;

    for current in &hobs {
        if let Hob::MemoryAllocationModule(module) = current
            && module.alloc_descriptor.name == MM_SUPERVISOR_HOB_MEMORY_ALLOC_MODULE_GUID
        {
            if idx_img < index * MAX_IMG_DATA as u64 {
                idx_img += 1;
                continue;
            }
            if idx_img >= index * MAX_IMG_DATA as u64 + MAX_IMG_DATA as u64 {
                has_more = true;
                continue;
            }

            misc_data.mm_images[(idx_img - index * MAX_IMG_DATA as u64) as usize] = ImageStruct {
                image_base: module.alloc_descriptor.memory_base_address,
                image_size: module.alloc_descriptor.memory_length,
                image_guid: *module.module_name.as_bytes(),
                image_name: [0u8; 100],
            };

            idx_img += 1;
        }
    }

    idx_img = if idx_img > index * MAX_IMG_DATA as u64 { idx_img - index * MAX_IMG_DATA as u64 } else { 0 };
    (has_more, idx_img)
}

fn handle_mmi_entry(index: u64, mmi_entry_comm_buffer: &mut MmPageAuditMmiEntryCommBuffer) -> (bool, u64) {
    let mut has_more = false;

    let state_info = security_state().save_state_info().expect("the save state info should be available");
    let n_cores = state_info.number_of_cores();

    let mut idx = index as usize * MAX_BUFF_CORE_COUNT;
    for core_idx in index as usize * MAX_BUFF_CORE_COUNT..n_cores {
        if core_idx >= index as usize * MAX_BUFF_CORE_COUNT + MAX_BUFF_CORE_COUNT {
            has_more = true;
            break;
        }
        let smbase = state_info.smbase(core_idx as usize).expect("Failed to get SMBASE");
        let mmi_entry_size = state_info.mmi_entry_size();
        let entry_bytes = unsafe {
            locate_mmi_entry(core_idx as usize, smbase, mmi_entry_size as usize).expect("Failed to locate MMI entry")
        };
        let entry = MemoryRange::new(smbase + SMM_HANDLER_OFFSET, mmi_entry_size).expect("MMI entry outside of MM RAM");
        let fixups = MmiEntryFixups::parse(entry_bytes).expect("Failed to parse MMI entry fixups");

        let gdtr_fixup = fixups.fixup32(FIXUP32_GDTR).expect("Failed to apply GDTR fixup");
        // read this pointer into a DescriptorTablePointer structure
        let gdtr_struct = unsafe { *(gdtr_fixup as usize as *const DescriptorTablePointer) };
        mmi_entry_comm_buffer.gdtr[core_idx - index as usize * MAX_BUFF_CORE_COUNT] = gdtr_struct;
        mmi_entry_comm_buffer.mmi_entry_base[core_idx - index as usize * MAX_BUFF_CORE_COUNT] = entry.base();
        mmi_entry_comm_buffer.mmi_save_state_base[core_idx - index as usize * MAX_BUFF_CORE_COUNT] =
            state_info.save_state_map_base(core_idx as usize).expect("Failed to get save state");
        idx += 1;
    }

    idx = if idx > index as usize * MAX_BUFF_CORE_COUNT { idx - index as usize * MAX_BUFF_CORE_COUNT } else { 0 };
    (has_more, idx as u64)
}

fn handle_unblocked_region(
    index: u64,
    unblock_region_comm_buffer: &mut MmPageAuditUnblockRegionCommBuffer,
) -> (bool, u64) {
    let mut has_more = false;

    let unblock_tracker = security_state().unblocked_tracker().state.lock();

    let mut idx = 0;
    for unblocked_region in unblock_tracker.iter_entries() {
        if idx >= index as usize * MAX_UNBLOCKED_REGION + MAX_UNBLOCKED_REGION {
            has_more = true;
            break;
        }
        if idx < index as usize * MAX_UNBLOCKED_REGION {
            idx += 1;
            continue;
        }
        let range = unblocked_region.range().expect("Unblocked region has no range");
        unblock_region_comm_buffer.unblocked_regions[idx - index as usize * MAX_UNBLOCKED_REGION]
            .memory_descriptor
            .physical_start = range.base();
        unblock_region_comm_buffer.unblocked_regions[idx - index as usize * MAX_UNBLOCKED_REGION]
            .memory_descriptor
            .reserved = 0;
        unblock_region_comm_buffer.unblocked_regions[idx - index as usize * MAX_UNBLOCKED_REGION]
            .memory_descriptor
            .virtual_start = range.base();
        unblock_region_comm_buffer.unblocked_regions[idx - index as usize * MAX_UNBLOCKED_REGION]
            .memory_descriptor
            .attribute = unblocked_region.attributes() as u64;
        unblock_region_comm_buffer.unblocked_regions[idx - index as usize * MAX_UNBLOCKED_REGION]
            .memory_descriptor
            .number_of_pages = range.pages();
        unblock_region_comm_buffer.unblocked_regions[idx - index as usize * MAX_UNBLOCKED_REGION].identifier_guid =
            *unblocked_region.identifier_guid().as_bytes();

        idx += 1;
    }

    idx = if idx > index as usize * MAX_UNBLOCKED_REGION { idx - index as usize * MAX_UNBLOCKED_REGION } else { 0 };
    (has_more, idx as u64)
}

pub fn mem_audit_handler(comm_buffer: *mut u8, comm_buffer_size: &mut usize) -> efi::Status {
    if comm_buffer.is_null() || *comm_buffer_size < MmPageAuditUnifiedCommBuffer::SIZE {
        log::error!(
            "mem_audit_handler: buffer too small ({} bytes, need at least {})",
            *comm_buffer_size,
            MmPageAuditUnifiedCommBuffer::SIZE,
        );
        return Status::INVALID_PARAMETER;
    }

    // Use zerocopy to read back the MmPageAuditCommHeader from the communication buffer.
    let header =
        match MmPageAuditCommHeader::from_bytes(unsafe { core::slice::from_raw_parts(comm_buffer, *comm_buffer_size) })
        {
            Some(h) => h,
            None => {
                log::error!("mem_audit_handler: buffer too small for header");
                return Status::INVALID_PARAMETER;
            }
        };

    let request_index = header.request_index;
    if request_index > 1000 {
        log::error!("mem_audit_handler: request index too large ({})", request_index);
        return Status::INVALID_PARAMETER;
    }

    let request = header.request_type;
    let request_type = match MmPageAuditRequestType::from_u64(request) {
        Some(rt) => rt,
        None => {
            log::error!("mem_audit_handler: unknown request type ({:?})", request);
            return Status::INVALID_PARAMETER;
        }
    };
    log::info!("mem_audit_handler: handling request type {:?}", request);
    match request_type {
        MmPageAuditRequestType::MmPageAuditTableEntry => {
            // Handle table entry request
            let mut table_entry = match MmPageAuditTableEntryCommBuffer::from_bytes(unsafe {
                core::slice::from_raw_parts(
                    comm_buffer.wrapping_add(MmPageAuditCommHeader::SIZE),
                    *comm_buffer_size - MmPageAuditCommHeader::SIZE,
                )
            }) {
                Some(h) => h,
                None => {
                    log::error!("mem_audit_handler: buffer too small for header");
                    return Status::INVALID_PARAMETER;
                }
            };

            let (has_more, pte_1g_cnt, pte_2m_cnt, pte_4k_cnt) = handle_table_entry(request_index, &mut table_entry);
            table_entry.pte_1g_cnt = pte_1g_cnt;
            table_entry.pte_2m_cnt = pte_2m_cnt;
            table_entry.pte_4k_cnt = pte_4k_cnt;
            table_entry.has_more = if !has_more { 0 } else { 1 };

            // write back the updated table entry to the communication buffer
            unsafe {
                core::ptr::copy_nonoverlapping(
                    table_entry.as_bytes().as_ptr(),
                    comm_buffer.wrapping_add(MmPageAuditCommHeader::SIZE),
                    table_entry.as_bytes().len(),
                );
            }

            log::info!(
                "mem_audit_handler: table entry handled, has_more: {}, pte_1g_cnt: {}, pte_2m_cnt: {}, pte_4k_cnt: {}",
                has_more,
                pte_1g_cnt,
                pte_2m_cnt,
                pte_4k_cnt
            );
        }
        MmPageAuditRequestType::MmPageAuditPdeEntry => {
            // Handle PDE entry request
            let mut pde_entry = match MmPageAuditPdeEntryCommBuffer::from_bytes(unsafe {
                core::slice::from_raw_parts(
                    comm_buffer.wrapping_add(MmPageAuditCommHeader::SIZE),
                    *comm_buffer_size - MmPageAuditCommHeader::SIZE,
                )
            }) {
                Some(h) => h,
                None => {
                    log::error!("mem_audit_handler: buffer too small for header");
                    return Status::INVALID_PARAMETER;
                }
            };

            let (has_more, pde_cnt) = handle_pde_entry(request_index, &mut pde_entry);
            pde_entry.pde_cnt = pde_cnt;
            pde_entry.has_more = if !has_more { 0 } else { 1 };

            // write back the updated PDE entry to the communication buffer
            unsafe {
                core::ptr::copy_nonoverlapping(
                    pde_entry.as_bytes().as_ptr(),
                    comm_buffer.wrapping_add(MmPageAuditCommHeader::SIZE),
                    pde_entry.as_bytes().len(),
                );
            }

            log::info!("mem_audit_handler: table entry handled, has_more: {}, pde_cnt: {}", has_more, pde_cnt);
        }
        MmPageAuditRequestType::MmPageAuditMiscData => {
            // Handle misc data request
            let mut misc_data = match MmPageAuditMiscDataCommBuffer::from_bytes(unsafe {
                core::slice::from_raw_parts(
                    comm_buffer.wrapping_add(MmPageAuditCommHeader::SIZE),
                    *comm_buffer_size - MmPageAuditCommHeader::SIZE,
                )
            }) {
                Some(h) => h,
                None => {
                    log::error!("mem_audit_handler: buffer too small for header");
                    return Status::INVALID_PARAMETER;
                }
            };
            misc_data.max_bit_width = cpuid_physical_address_bits();
            log::info!("mem_audit_handler: max_bit_width set to {}", misc_data.max_bit_width);
            misc_data.idtr = read_idtr();

            // Stack is derived in this case
            let state_info = security_state().save_state_info().expect("the save state info should be available");
            let smbase = state_info.smbase(0).expect("Failed to get SMBASE");
            let mmi_entry_size = state_info.mmi_entry_size();
            let entry_bytes =
                unsafe { locate_mmi_entry(0, smbase, mmi_entry_size as usize).expect("Failed to locate MMI entry") };
            let fixups = MmiEntryFixups::parse(entry_bytes).expect("Failed to parse MMI entry fixups");

            let supv = MmSupervisorCore::instance();
            let stack = fixups.fixup32(FIXUP32_STACK_CPL0).expect("Failed to get stack fixup");
            let stack_tile = supv.syscall_interface.get_stack_tile_size().expect("Failed to get stack tile size");
            // This stack here is the bottom of the stack, with an 8-byte offset that records the cpu index.
            let stack_top = stack - stack_tile as u32 + 8;
            let hob_list = init_state().user_hob_list().expect("User HOB list should be set");

            misc_data.supervisor_stack_base = stack_top as u64;
            misc_data.supervisor_stack_size = (stack_tile * state_info.number_of_cores()) as u64;
            misc_data.user_stack_base = supv.syscall_interface.get_cpl3_stack_base().expect("Failed to get CPL3 stack");
            misc_data.user_stack_size = (stack_tile * state_info.number_of_cores()) as u64;

            let config = security_state().comm_buffer_config().expect("Communication buffers not initialized");
            misc_data.supervisor_comm_buffer_base = config.supervisor.external_address;
            misc_data.supervisor_comm_buffer_size = config.supervisor.size;
            misc_data.user_comm_buffer_base = config.user.external_address;
            misc_data.user_comm_buffer_size = config.user.size;

            let phit_hob = unsafe { (hob_list.base() as *const u8).cast::<PhaseHandoffInformationTable>().as_ref() }
                .expect("Failed to get phase handoff information");
            let handoff = Hob::Handoff(phit_hob);

            // write back the updated misc data to the communication buffer
            unsafe {
                with_user_access(|| {
                    let (has_more, img_data_cnt) = handle_img_data(request_index, &mut misc_data, handoff);
                    log::info!(
                        "Handled image data for index {request_index}: has_more = {has_more}, img_data_cnt = {img_data_cnt}"
                    );
                    misc_data.mm_images_cnt = img_data_cnt;
                    misc_data.has_more = if !has_more { 0 } else { 1 };
                });

                core::ptr::copy_nonoverlapping(
                    misc_data.as_bytes().as_ptr(),
                    comm_buffer.wrapping_add(MmPageAuditCommHeader::SIZE),
                    misc_data.as_bytes().len(),
                );
            }
        }
        MmPageAuditRequestType::MmPageAuditClearData => {
            // Handle clear data request
            log::info!("Clearing MM page audit data, nothing to do here because we are stateless..?");
        }
        MmPageAuditRequestType::MmPageAuditMmiEntry => {
            // Handle MMI entry request
            let mut mmi_entry_comm_buffer = match MmPageAuditMmiEntryCommBuffer::from_bytes(unsafe {
                core::slice::from_raw_parts(
                    comm_buffer.wrapping_add(MmPageAuditCommHeader::SIZE),
                    MmPageAuditMmiEntryCommBuffer::SIZE,
                )
            }) {
                Some(buf) => buf,
                None => {
                    log::error!("Failed to get MMI entry communication buffer");
                    return efi::Status::LOAD_ERROR;
                }
            };

            let state_info = security_state().save_state_info().expect("the save state info should be available");
            let mmi_entry_size = state_info.mmi_entry_size();

            mmi_entry_comm_buffer.mmi_entry_size = mmi_entry_size;
            mmi_entry_comm_buffer.mmi_save_state_size = SMRAM_SAVE_STATE_MAP_SIZE as u64;

            let (has_more, mmi_entry_cnt) = handle_mmi_entry(request_index, &mut mmi_entry_comm_buffer);
            mmi_entry_comm_buffer.has_more = if !has_more { 0 } else { 1 };
            mmi_entry_comm_buffer.mmi_entry_count = mmi_entry_cnt;
            log::info!(
                "Handled MMI entry for index {request_index}: has_more = {has_more}, mmi_entry_cnt = {mmi_entry_cnt}"
            );

            // write back the updated misc data to the communication buffer
            unsafe {
                core::ptr::copy_nonoverlapping(
                    mmi_entry_comm_buffer.as_bytes().as_ptr(),
                    comm_buffer.wrapping_add(MmPageAuditCommHeader::SIZE),
                    mmi_entry_comm_buffer.as_bytes().len(),
                );
            }
        }
        MmPageAuditRequestType::MmPageAuditGuardPage => {
            // TODO: Handle guard page request
            log::info!("Handling guard page request... We just cannot do that yet");
        }
        MmPageAuditRequestType::MmPageAuditUnblockRegion => {
            // Handle unblock region request
            let mut unblock_region_comm_buffer = match MmPageAuditUnblockRegionCommBuffer::from_bytes(unsafe {
                core::slice::from_raw_parts(
                    comm_buffer.wrapping_add(MmPageAuditCommHeader::SIZE),
                    MmPageAuditUnblockRegionCommBuffer::SIZE,
                )
            }) {
                Some(buf) => buf,
                None => {
                    log::error!("Failed to get unblock region communication buffer");
                    return efi::Status::LOAD_ERROR;
                }
            };

            let (has_more, region_cnt) = handle_unblocked_region(request_index, &mut unblock_region_comm_buffer);
            unblock_region_comm_buffer.has_more = if !has_more { 0 } else { 1 };
            unblock_region_comm_buffer.unblocked_region_count = region_cnt;
            log::info!(
                "Handled unblocked region for index {request_index}: has_more = {has_more}, region_cnt = {region_cnt}"
            );

            // write back the updated misc data to the communication buffer
            unsafe {
                core::ptr::copy_nonoverlapping(
                    unblock_region_comm_buffer.as_bytes().as_ptr(),
                    comm_buffer.wrapping_add(MmPageAuditCommHeader::SIZE),
                    unblock_region_comm_buffer.as_bytes().len(),
                );
            }
        }
    }

    // // SAFETY: the buffer holds a complete header (checked above) and is writable under this
    // // handler's own contract.
    // unsafe { write_request_result(comm_buffer, status) };

    efi::Status::SUCCESS
}
