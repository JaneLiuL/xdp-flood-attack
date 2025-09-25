#![no_std]
#![no_main]

use core::mem;

use aya_ebpf::{
    bindings::xdp_action, 
    cty::c_void,
    helpers::bpf_get_smp_processor_id,
    helpers::generated::bpf_map_lookup_percpu_elem, 
    macros::{xdp,map}, 
    programs::XdpContext}
    ;
use aya_log_ebpf::info;


use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr},
    udp::UdpHdr,
};
use core::net::Ipv4Addr;

#[map]
static  mut COUNTER: aya_ebpf::maps::PerCpuArray<u32> = aya_ebpf::maps::PerCpuArray::<u32>::with_max_entries(1, 0);
const THRESHOLD: u32 = 1000;
const CPU_CORES: u32 = 4;

#[derive(Debug)]
enum ExecutionError {
    PointerOverflow,
    PointerOutOfBounds,
    FailedToGetCounter,
}

#[xdp]
pub fn poc_ddos_xdp(ctx: XdpContext) -> u32 {
    match try_poc_ddos_xdp(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}


#[inline(always)]
fn get_mut_ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*mut T, ExecutionError> {
    let ptr: *const T = get_ptr_at(ctx, offset)?;
    Ok(ptr as *mut T)   

}

#[inline(always)]
fn get_ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ExecutionError> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();

    let new_ptr = start
            .checked_add(offset)
            .ok_or(ExecutionError::PointerOverflow)?;
    let new_end = new_ptr
            .checked_add(len)
            .ok_or(ExecutionError::PointerOverflow)?;
    if new_end > end {
        return Err(ExecutionError::PointerOutOfBounds);
    }
    Ok((start + offset) as *const T)
    
}

fn try_poc_ddos_xdp(ctx: XdpContext) -> Result<u32, ExecutionError> {
    let eth_hdr: *mut EthHdr = get_mut_ptr_at(&ctx, 0)?;
    match unsafe { (*eth_hdr).ether_type } {
        0x0800_u16 => {info!(&ctx, "IPv4 packet");}
        // EtherType::Ipv4 => {}
        _ => return Ok(xdp_action::XDP_PASS),
    }
    // Log a message
    let ip_hdr: *mut Ipv4Hdr = get_mut_ptr_at(&ctx, EthHdr::LEN)?;
    match unsafe { {*ip_hdr}.proto} {
        IpProto::Udp => {}
        _ => return Ok(xdp_action::XDP_PASS),
    }

    let udp_hdr: *const UdpHdr = get_ptr_at(&ctx, EthHdr::LEN + Ipv4Hdr::LEN)?;
    let port = u16::from_be(unsafe { (*udp_hdr).dst_port() });

    if port == 53 {
        return Ok(xdp_action::XDP_PASS);
    }

    let total = get_total_cpu_counter(CPU_CORES);
    if total >= THRESHOLD {
        unsafe {
            // Change the destination MAC addresses and Ip to the honeypot
            (*eth_hdr).dst_addr = [0xF0, 0x2F, 0x4B, 0x14, 0x2D, 0x78];
            let ip_str = "192.168.0.1";
    
            // 解析字符串为 Ipv4Addr
            let ipv4 = ip_str.parse::<Ipv4Addr>().expect("not valid ipv4");
    
            // 转换为 [u8; 4]
            (*ip_hdr).dst_addr = ipv4.octets();
            // (*ip_hdr).dst_addr = [u8; 4]::from_be_bytes([192, 168, 2, 37]).to_be();
            // Change the Mac address of the packet to the current interface MAC address
            (*eth_hdr).src_addr = [0xbc, 0x09, 0x1b, 0x98, 0x40, 0xae];

            // Get the current CPU core index
            let cpu = bpf_get_smp_processor_id();

            info!(
                &ctx,
                "CPU: {} is redirecting UDP packet to honeypot and mac: {:mac}",
                cpu,
                (*eth_hdr).dst_addr
            );
        }
        return Ok(xdp_action::XDP_TX);
    }


    unsafe {
        let counter = COUNTER
                        .get_ptr_mut(0)
                        .ok_or(ExecutionError::FailedToGetCounter)?;
        if *counter < THRESHOLD {
            *counter += 1;
            return Ok(xdp_action::XDP_PASS);
        }
        Ok(xdp_action::XDP_PASS);
    }
    info!(&ctx, "Packet received and processed");

    // Return XDP_PASS action
    Ok(xdp_action::XDP_PASS)
}

#[inline(always)]
fn get_total_cpu_counter(cpu_cores: u32) -> u32 {
    let mut sum: u32 = 0;
    for cpu in 0..cpu_cores {
        let c = unsafe {
            bpf_map_lookup_percpu_elem(
                &mut COUNTER as *mut _ as *mut c_void,
                &0 as *const _ as *const c_void,
                cpu,
            )
        };
        
        if !c.is_null() {
            unsafe {
                let counter = &mut *(c as *mut u32);
                sum += *counter;
            }
        }
    }
    sum
}


// fn try_poc_ddos_xdp(ctx: XdpContext) -> Result<u32, u32> {
//     info!(&ctx, "received a packet");
//     Ok(xdp_action::XDP_PASS)
// }

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
