use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

pub fn lock_unpoison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn read_unpoison<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|e| e.into_inner())
}

pub fn write_unpoison<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|e| e.into_inner())
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    crate::security::ct_eq_hmac(a, b)
}

pub fn fnv1a_128_hex(data: &[u8]) -> String {
    const OFFSET_BASIS: u128 = 0x6c62272e07bb014262b821756295c58d_u128;
    const PRIME: u128 = 0x0000000001000000000000000000013b_u128;
    let mut h = OFFSET_BASIS;
    for &b in data {
        h ^= b as u128;
        h = h.wrapping_mul(PRIME);
    }
    format!("{h:032x}")
}

pub fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((addr_str, mask_str)) = cidr.trim().split_once('/') else {
        return cidr
            .trim()
            .parse::<IpAddr>()
            .map(|c| c == ip)
            .unwrap_or(false);
    };
    let Ok(net) = addr_str.trim().parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix_len) = mask_str.trim().parse::<u32>() else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix_len <= 32 => {
            if prefix_len == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix_len);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix_len <= 128 => {
            if prefix_len == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix_len);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

pub fn is_valid_cidr(cidr: &str) -> bool {
    let trimmed = cidr.trim();
    if let Some((addr_str, mask_str)) = trimmed.split_once('/') {
        let Ok(net) = addr_str.trim().parse::<IpAddr>() else {
            return false;
        };
        let Ok(prefix) = mask_str.trim().parse::<u32>() else {
            return false;
        };
        match net {
            IpAddr::V4(_) => prefix <= 32,
            IpAddr::V6(_) => prefix <= 128,
        }
    } else {
        trimmed.parse::<IpAddr>().is_ok()
    }
}
