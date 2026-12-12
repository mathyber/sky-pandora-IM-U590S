//! Snapshots of a running machine (Rust format, not the Python .snap).
//!
//! A snapshot holds guest RAM, CPU registers (all banked modes), the CP15 state the
//! ARM926 MMU uses, and the state of every device model. Static configuration (tables,
//! the NAND image itself, hooks) is rebuilt from the firmware when the machine is built,
//! then the snapshot is applied in place.
//!
//! Snapshots contain the device NV data (nv_dump.json items): never commit them
//! (`*.snap` is gitignored).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{BuildHasher, Hash};

pub struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, at: 0 }
    }
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.at + n > self.data.len() {
            return Err("snapshot truncated".into());
        }
        let out = &self.data[self.at..self.at + n];
        self.at += n;
        Ok(out)
    }
    pub fn done(&self) -> bool {
        self.at == self.data.len()
    }
}

/// State that can be written to a snapshot and read back in place.
pub trait Snap {
    fn put(&self, w: &mut Vec<u8>);
    fn get(&mut self, r: &mut Reader) -> Result<(), String>;
}

macro_rules! snap_int {
    ($($t:ty),*) => {$(
        impl Snap for $t {
            fn put(&self, w: &mut Vec<u8>) {
                w.extend_from_slice(&self.to_le_bytes());
            }
            fn get(&mut self, r: &mut Reader) -> Result<(), String> {
                let b = r.bytes(std::mem::size_of::<$t>())?;
                *self = <$t>::from_le_bytes(b.try_into().unwrap());
                Ok(())
            }
        }
    )*};
}
snap_int!(u8, u16, u32, u64, i32, i64);

impl Snap for usize {
    fn put(&self, w: &mut Vec<u8>) {
        (*self as u64).put(w)
    }
    fn get(&mut self, r: &mut Reader) -> Result<(), String> {
        let mut v = 0u64;
        v.get(r)?;
        *self = v as usize;
        Ok(())
    }
}

impl Snap for bool {
    fn put(&self, w: &mut Vec<u8>) {
        w.push(*self as u8)
    }
    fn get(&mut self, r: &mut Reader) -> Result<(), String> {
        *self = match r.bytes(1)?[0] {
            0 => false,
            1 => true,
            v => return Err(format!("bad bool {v}")),
        };
        Ok(())
    }
}

impl Snap for String {
    fn put(&self, w: &mut Vec<u8>) {
        self.len().put(w);
        w.extend_from_slice(self.as_bytes());
    }
    fn get(&mut self, r: &mut Reader) -> Result<(), String> {
        let mut n = 0usize;
        n.get(r)?;
        *self = String::from_utf8(r.bytes(n)?.to_vec()).map_err(|e| e.to_string())?;
        Ok(())
    }
}

impl<T: Snap + Default> Snap for Option<T> {
    fn put(&self, w: &mut Vec<u8>) {
        match self {
            None => w.push(0),
            Some(v) => {
                w.push(1);
                v.put(w);
            }
        }
    }
    fn get(&mut self, r: &mut Reader) -> Result<(), String> {
        *self = match r.bytes(1)?[0] {
            0 => None,
            1 => {
                let mut v = T::default();
                v.get(r)?;
                Some(v)
            }
            v => return Err(format!("bad option tag {v}")),
        };
        Ok(())
    }
}

impl<T: Snap + Default> Snap for Vec<T> {
    fn put(&self, w: &mut Vec<u8>) {
        self.len().put(w);
        for v in self {
            v.put(w);
        }
    }
    fn get(&mut self, r: &mut Reader) -> Result<(), String> {
        let mut n = 0usize;
        n.get(r)?;
        self.clear();
        for _ in 0..n {
            let mut v = T::default();
            v.get(r)?;
            self.push(v);
        }
        Ok(())
    }
}

impl<T: Snap, const N: usize> Snap for [T; N] {
    fn put(&self, w: &mut Vec<u8>) {
        for v in self {
            v.put(w);
        }
    }
    fn get(&mut self, r: &mut Reader) -> Result<(), String> {
        for v in self.iter_mut() {
            v.get(r)?;
        }
        Ok(())
    }
}

macro_rules! snap_tuple {
    ($($n:tt $t:ident),*) => {
        impl<$($t: Snap),*> Snap for ($($t,)*) {
            fn put(&self, w: &mut Vec<u8>) {
                $(self.$n.put(w);)*
            }
            fn get(&mut self, r: &mut Reader) -> Result<(), String> {
                $(self.$n.get(r)?;)*
                Ok(())
            }
        }
    };
}
snap_tuple!(0 A, 1 B);
snap_tuple!(0 A, 1 B, 2 C);

/// Maps are written in key order, so equal states give equal files.
impl<K: Snap + Default + Eq + Hash + Ord + Clone, V: Snap + Default, S: BuildHasher + Default> Snap for HashMap<K, V, S> {
    fn put(&self, w: &mut Vec<u8>) {
        let mut keys: Vec<&K> = self.keys().collect();
        keys.sort();
        self.len().put(w);
        for k in keys {
            k.put(w);
            self[k].put(w);
        }
    }
    fn get(&mut self, r: &mut Reader) -> Result<(), String> {
        let mut n = 0usize;
        n.get(r)?;
        self.clear();
        for _ in 0..n {
            let (mut k, mut v) = (K::default(), V::default());
            k.get(r)?;
            v.get(r)?;
            self.insert(k, v);
        }
        Ok(())
    }
}

impl<K: Snap + Default + Eq + Hash + Ord, S: BuildHasher + Default> Snap for HashSet<K, S> {
    fn put(&self, w: &mut Vec<u8>) {
        let mut keys: Vec<&K> = self.iter().collect();
        keys.sort();
        self.len().put(w);
        for k in keys {
            k.put(w);
        }
    }
    fn get(&mut self, r: &mut Reader) -> Result<(), String> {
        let mut n = 0usize;
        n.get(r)?;
        self.clear();
        for _ in 0..n {
            let mut k = K::default();
            k.get(r)?;
            self.insert(k);
        }
        Ok(())
    }
}

impl<K: Snap + Default + Ord, V: Snap + Default> Snap for BTreeMap<K, V> {
    fn put(&self, w: &mut Vec<u8>) {
        self.len().put(w);
        for (k, v) in self {
            k.put(w);
            v.put(w);
        }
    }
    fn get(&mut self, r: &mut Reader) -> Result<(), String> {
        let mut n = 0usize;
        n.get(r)?;
        self.clear();
        for _ in 0..n {
            let (mut k, mut v) = (K::default(), V::default());
            k.get(r)?;
            v.get(r)?;
            self.insert(k, v);
        }
        Ok(())
    }
}

impl<K: Snap + Default + Ord> Snap for BTreeSet<K> {
    fn put(&self, w: &mut Vec<u8>) {
        self.len().put(w);
        for k in self {
            k.put(w);
        }
    }
    fn get(&mut self, r: &mut Reader) -> Result<(), String> {
        let mut n = 0usize;
        n.get(r)?;
        self.clear();
        for _ in 0..n {
            let mut k = K::default();
            k.get(r)?;
            self.insert(k);
        }
        Ok(())
    }
}

/// `snap_struct!(Type { saved, fields; skip static, fields })` implements `Snap`.
/// The destructuring names every field, so adding a field without deciding
/// whether it is saved fails to compile.
#[macro_export]
macro_rules! snap_struct {
    ($t:ident { $($f:ident),* $(,)? $(; skip $($s:ident),* $(,)?)? }) => {
        impl $crate::snap::Snap for $t {
            fn put(&self, w: &mut Vec<u8>) {
                let $t { $($f,)* $($($s: _,)*)? } = self;
                $($crate::snap::Snap::put($f, w);)*
            }
            fn get(&mut self, r: &mut $crate::snap::Reader) -> Result<(), String> {
                let $t { $($f,)* $($($s: _,)*)? } = self;
                $($crate::snap::Snap::get($f, r)?;)*
                Ok(())
            }
        }
    };
}

/// Fieldless enums written as their index.
#[macro_export]
macro_rules! snap_enum {
    ($t:ident { $($v:ident),* $(,)? }) => {
        impl $crate::snap::Snap for $t {
            fn put(&self, w: &mut Vec<u8>) {
                let all = [$($t::$v),*];
                w.push(all.iter().position(|v| v == self).unwrap() as u8);
            }
            fn get(&mut self, r: &mut $crate::snap::Reader) -> Result<(), String> {
                let all = [$($t::$v),*];
                let i = r.bytes(1)?[0] as usize;
                *self = *<[$t]>::get(&all[..], i).ok_or_else(|| format!("bad {} {i}", stringify!($t)))?;
                Ok(())
            }
        }
    };
}

#[macro_export]
macro_rules! snap_put {
    ($w:expr; $($v:expr),* $(,)?) => { $($crate::snap::Snap::put(&$v, $w);)* };
}

#[macro_export]
macro_rules! snap_get {
    ($r:expr; $($v:expr),* $(,)?) => { $($crate::snap::Snap::get(&mut $v, $r)?;)* };
}
