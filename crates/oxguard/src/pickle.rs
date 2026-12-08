//! A small Python `pickle` codec: just enough for the `fail2ban-client` socket protocol, which
//! sends a list of strings and receives `(code, result)` tuples.
//!
//! Decoding understands protocols 0 to 5 as far as plain data goes (None, bool, int, float, str,
//! bytes, list, tuple, dict); anything that would run code in Python (`GLOBAL`, `REDUCE`, …) is
//! refused. Encoding writes protocol 2, which every Python 3 reads.

use std::collections::HashMap;

/// A pickled value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `None`.
    None,
    /// `True` / `False`.
    Bool(bool),
    /// An integer that fits 64 bits.
    Int(i64),
    /// A float.
    Float(f64),
    /// A text string.
    Str(String),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A list.
    List(Vec<Value>),
    /// A tuple.
    Tuple(Vec<Value>),
    /// A dict, in insertion order.
    Dict(Vec<(Value, Value)>),
    /// A Python `Exception(message)`: what `fail2ban-client` expects after a failed command.
    /// Can be written but never read.
    Error(String),
}

impl Value {
    /// Shorthand for a string value.
    pub fn str(s: impl Into<String>) -> Value {
        Value::Str(s.into())
    }
    /// The text of a `Str`.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    /// The items of a list or tuple.
    pub fn as_seq(&self) -> Option<&[Value]> {
        match self {
            Value::List(v) | Value::Tuple(v) => Some(v),
            _ => None,
        }
    }
    /// Text of any scalar, the way the Python client's `str()` would show it.
    pub fn to_text(&self) -> String {
        match self {
            Value::Str(s) => s.clone(),
            Value::Int(i) => i.to_string(),
            Value::Float(f) => f.to_string(),
            Value::Bool(b) => if *b { "True" } else { "False" }.into(),
            Value::None => "None".into(),
            Value::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
            _ => String::new(),
        }
    }
}

const MAX_ITEMS: usize = 1_000_000;

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.b.len());
        let end = end.ok_or("truncated pickle")?;
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("2")))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn i32(&mut self) -> Result<i32, String> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8")))
    }
    fn len(&mut self, n: u64) -> Result<usize, String> {
        usize::try_from(n)
            .ok()
            .filter(|n| *n <= self.b.len())
            .ok_or_else(|| "bad length in pickle".to_string())
    }
    fn line(&mut self) -> Result<&'a str, String> {
        let rest = &self.b[self.pos..];
        let n = rest
            .iter()
            .position(|c| *c == b'\n')
            .ok_or("unterminated line")?;
        self.pos += n + 1;
        std::str::from_utf8(&rest[..n]).map_err(|e| e.to_string())
    }
}

fn long_from_le(bytes: &[u8]) -> Result<i64, String> {
    if bytes.is_empty() {
        return Ok(0);
    }
    if bytes.len() > 8 {
        let neg = bytes[bytes.len() - 1] & 0x80 != 0;
        let fill = if neg { 0xff } else { 0 };
        if bytes[8..].iter().any(|b| *b != fill) {
            return Err("integer too large".into());
        }
    }
    let mut buf = [if bytes[bytes.len().min(8) - 1] & 0x80 != 0 {
        0xff
    } else {
        0
    }; 8];
    let n = bytes.len().min(8);
    buf[..n].copy_from_slice(&bytes[..n]);
    Ok(i64::from_le_bytes(buf))
}

fn text(b: &[u8]) -> Result<Value, String> {
    String::from_utf8(b.to_vec())
        .map(Value::Str)
        .map_err(|e| e.to_string())
}

/// Decode one pickle.
pub fn loads(buf: &[u8]) -> Result<Value, String> {
    let mut r = Reader { b: buf, pos: 0 };
    let mut stack: Vec<Value> = Vec::new();
    let mut marks: Vec<usize> = Vec::new();
    let mut memo: HashMap<u64, Value> = HashMap::new();
    macro_rules! pop {
        () => {
            stack.pop().ok_or("pickle stack underflow")?
        };
    }
    let mark = |marks: &mut Vec<usize>| marks.pop().ok_or("pickle without mark".to_string());
    loop {
        if stack.len() > MAX_ITEMS {
            return Err("pickle too large".into());
        }
        let op = r.u8()?;
        match op {
            0x80 => {
                r.u8()?; // PROTO
            }
            0x95 => {
                r.take(8)?; // FRAME
            }
            b'.' => return stack.pop().ok_or_else(|| "empty pickle".to_string()),
            b'N' => stack.push(Value::None),
            0x88 => stack.push(Value::Bool(true)),
            0x89 => stack.push(Value::Bool(false)),
            b'K' => stack.push(Value::Int(i64::from(r.u8()?))),
            b'M' => stack.push(Value::Int(i64::from(r.u16()?))),
            b'J' => stack.push(Value::Int(i64::from(r.i32()?))),
            0x8a => {
                let n = usize::from(r.u8()?);
                stack.push(Value::Int(long_from_le(r.take(n)?)?));
            }
            0x8b => {
                let n = r.u32()?;
                let n = r.len(u64::from(n))?;
                stack.push(Value::Int(long_from_le(r.take(n)?)?));
            }
            b'I' => {
                let l = r.line()?.trim();
                stack.push(match l {
                    "00" => Value::Bool(false),
                    "01" => Value::Bool(true),
                    _ => Value::Int(l.parse().map_err(|_| "bad INT".to_string())?),
                });
            }
            b'L' => {
                let l = r.line()?.trim().trim_end_matches('L');
                stack.push(Value::Int(l.parse().map_err(|_| "bad LONG".to_string())?));
            }
            b'G' => {
                let v = r.take(8)?;
                stack.push(Value::Float(f64::from_be_bytes(v.try_into().expect("8"))));
            }
            b'X' => {
                let n = r.u32()?;
                let n = r.len(u64::from(n))?;
                stack.push(text(r.take(n)?)?);
            }
            0x8c => {
                let n = usize::from(r.u8()?);
                stack.push(text(r.take(n)?)?);
            }
            0x8d => {
                let n = r.u64()?;
                let n = r.len(n)?;
                stack.push(text(r.take(n)?)?);
            }
            b'U' => {
                let n = usize::from(r.u8()?);
                stack.push(text(r.take(n)?)?); // Python 2 str
            }
            b'T' => {
                let n = r.i32()?;
                let n = r.len(u64::try_from(n).map_err(|_| "negative length".to_string())?)?;
                stack.push(text(r.take(n)?)?);
            }
            b'B' => {
                let n = r.u32()?;
                let n = r.len(u64::from(n))?;
                stack.push(Value::Bytes(r.take(n)?.to_vec()));
            }
            b'C' => {
                let n = usize::from(r.u8()?);
                stack.push(Value::Bytes(r.take(n)?.to_vec()));
            }
            0x8e => {
                let n = r.u64()?;
                let n = r.len(n)?;
                stack.push(Value::Bytes(r.take(n)?.to_vec()));
            }
            b']' => stack.push(Value::List(vec![])),
            b'}' => stack.push(Value::Dict(vec![])),
            b')' => stack.push(Value::Tuple(vec![])),
            b'(' => marks.push(stack.len()),
            b'l' => {
                let m = mark(&mut marks)?;
                let items = stack.split_off(m);
                stack.push(Value::List(items));
            }
            b't' => {
                let m = mark(&mut marks)?;
                let items = stack.split_off(m);
                stack.push(Value::Tuple(items));
            }
            0x85 | 0x86 | 0x87 => {
                let n = usize::from(op - 0x84);
                if stack.len() < n {
                    return Err("pickle stack underflow".into());
                }
                let items = stack.split_off(stack.len() - n);
                stack.push(Value::Tuple(items));
            }
            b'a' => {
                let v = pop!();
                match stack.last_mut() {
                    Some(Value::List(l)) => l.push(v),
                    _ => return Err("APPEND to a non-list".into()),
                }
            }
            b'e' => {
                let m = mark(&mut marks)?;
                let items = stack.split_off(m);
                match stack.last_mut() {
                    Some(Value::List(l)) => l.extend(items),
                    _ => return Err("APPENDS to a non-list".into()),
                }
            }
            b's' => {
                let v = pop!();
                let k = pop!();
                match stack.last_mut() {
                    Some(Value::Dict(d)) => d.push((k, v)),
                    _ => return Err("SETITEM on a non-dict".into()),
                }
            }
            b'u' => {
                let m = mark(&mut marks)?;
                let items = stack.split_off(m);
                match stack.last_mut() {
                    Some(Value::Dict(d)) => {
                        let mut it = items.into_iter();
                        while let (Some(k), Some(v)) = (it.next(), it.next()) {
                            d.push((k, v));
                        }
                    }
                    _ => return Err("SETITEMS on a non-dict".into()),
                }
            }
            0x94 => {
                let v = stack.last().cloned().ok_or("MEMOIZE on empty stack")?;
                let idx = memo.len() as u64;
                memo.insert(idx, v);
            }
            b'q' => {
                let i = u64::from(r.u8()?);
                let v = stack.last().cloned().ok_or("BINPUT on empty stack")?;
                memo.insert(i, v);
            }
            b'r' => {
                let i = u64::from(r.u32()?);
                let v = stack.last().cloned().ok_or("LONG_BINPUT on empty stack")?;
                memo.insert(i, v);
            }
            b'h' => {
                let i = u64::from(r.u8()?);
                stack.push(memo.get(&i).cloned().ok_or("BINGET of unknown memo")?);
            }
            b'j' => {
                let i = u64::from(r.u32()?);
                stack.push(memo.get(&i).cloned().ok_or("LONG_BINGET of unknown memo")?);
            }
            other => return Err(format!("unsupported pickle opcode 0x{other:02x}")),
        }
    }
}

fn put(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::None => out.push(b'N'),
        Value::Bool(true) => out.push(0x88),
        Value::Bool(false) => out.push(0x89),
        Value::Int(i) => {
            if let Ok(n) = i32::try_from(*i) {
                out.push(b'J');
                out.extend_from_slice(&n.to_le_bytes());
            } else {
                out.push(0x8a);
                out.push(8);
                out.extend_from_slice(&i.to_le_bytes());
            }
        }
        Value::Float(f) => {
            out.push(b'G');
            out.extend_from_slice(&f.to_be_bytes());
        }
        Value::Str(s) => {
            out.push(b'X');
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        Value::Bytes(b) => {
            // protocol 2 has no bytes opcode; send it as text like Python 2's str would be
            put(out, &Value::Str(String::from_utf8_lossy(b).into_owned()));
        }
        Value::List(items) => {
            out.push(b']');
            if !items.is_empty() {
                out.push(b'(');
                items.iter().for_each(|i| put(out, i));
                out.push(b'e');
            }
        }
        Value::Tuple(items) => match items.len() {
            0 => out.push(b')'),
            1..=3 => {
                items.iter().for_each(|i| put(out, i));
                out.push(0x84 + items.len() as u8);
            }
            _ => {
                out.push(b'(');
                items.iter().for_each(|i| put(out, i));
                out.push(b't');
            }
        },
        Value::Error(msg) => {
            out.extend_from_slice(b"cbuiltins\nException\n");
            put(out, &Value::Str(msg.clone()));
            out.push(0x85); // TUPLE1
            out.push(b'R'); // REDUCE
        }
        Value::Dict(items) => {
            out.push(b'}');
            if !items.is_empty() {
                out.push(b'(');
                for (k, v) in items {
                    put(out, k);
                    put(out, v);
                }
                out.push(b'u');
            }
        }
    }
}

/// Encode a value as a protocol 2 pickle.
pub fn dumps(v: &Value) -> Vec<u8> {
    let mut out = vec![0x80, 2];
    put(&mut out, v);
    out.push(b'.');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(x: &str) -> Value {
        Value::str(x)
    }

    #[test]
    fn reads_python_protocol_5() {
        // pickle.dumps(["status", "sshd"], 5)
        let b = [
            128, 5, 149, 21, 0, 0, 0, 0, 0, 0, 0, 93, 148, 40, 140, 6, 115, 116, 97, 116, 117, 115,
            148, 140, 4, 115, 115, 104, 100, 148, 101, 46,
        ];
        assert_eq!(
            loads(&b).unwrap(),
            Value::List(vec![s("status"), s("sshd")])
        );
    }

    #[test]
    fn reads_nested_lists_and_memo_gets() {
        // pickle.dumps(["reload", "--all", ["--unban"], [["set", "sshd", "addlogpath", "/var/log/x"], ["start", "sshd"]]], 5)
        let b = [
            128, 5, 149, 96, 0, 0, 0, 0, 0, 0, 0, 93, 148, 40, 140, 6, 114, 101, 108, 111, 97, 100,
            148, 140, 5, 45, 45, 97, 108, 108, 148, 93, 148, 140, 7, 45, 45, 117, 110, 98, 97, 110,
            148, 97, 93, 148, 40, 93, 148, 40, 140, 3, 115, 101, 116, 148, 140, 4, 115, 115, 104,
            100, 148, 140, 10, 97, 100, 100, 108, 111, 103, 112, 97, 116, 104, 148, 140, 10, 47,
            118, 97, 114, 47, 108, 111, 103, 47, 120, 148, 101, 93, 148, 40, 140, 5, 115, 116, 97,
            114, 116, 148, 104, 8, 101, 101, 101, 46,
        ];
        let v = loads(&b).unwrap();
        let items = v.as_seq().unwrap();
        assert_eq!(items[0], s("reload"));
        assert_eq!(items[1], s("--all"));
        assert_eq!(items[2], Value::List(vec![s("--unban")]));
        let stream = items[3].as_seq().unwrap();
        assert_eq!(stream.len(), 2);
        assert_eq!(
            stream[1],
            Value::List(vec![s("start"), s("sshd")]),
            "memoized string came back through BINGET"
        );
    }

    #[test]
    fn reads_float_protocol_5_and_protocol_2() {
        let ping5 = [
            128, 5, 149, 21, 0, 0, 0, 0, 0, 0, 0, 93, 148, 40, 140, 4, 112, 105, 110, 103, 148, 71,
            63, 185, 153, 153, 153, 153, 153, 154, 101, 46,
        ];
        assert_eq!(
            loads(&ping5).unwrap(),
            Value::List(vec![s("ping"), Value::Float(0.1)])
        );
        // pickle.dumps(["ping"], 2)
        let ping2 = [
            128, 2, 93, 113, 0, 88, 4, 0, 0, 0, 112, 105, 110, 103, 113, 1, 97, 46,
        ];
        assert_eq!(loads(&ping2).unwrap(), Value::List(vec![s("ping")]));
    }

    #[test]
    fn reads_scalars_protocol_4() {
        // pickle.dumps(["a", True, 7, 70000, None, ("t", 1)], 4)
        let b = [
            128, 4, 149, 26, 0, 0, 0, 0, 0, 0, 0, 93, 148, 40, 140, 1, 97, 148, 136, 75, 7, 74,
            112, 17, 1, 0, 78, 140, 1, 116, 148, 75, 1, 134, 148, 101, 46,
        ];
        assert_eq!(
            loads(&b).unwrap(),
            Value::List(vec![
                s("a"),
                Value::Bool(true),
                Value::Int(7),
                Value::Int(70000),
                Value::None,
                Value::Tuple(vec![s("t"), Value::Int(1)]),
            ])
        );
    }

    #[test]
    fn roundtrip() {
        let v = Value::Tuple(vec![
            Value::Int(0),
            Value::List(vec![
                Value::Tuple(vec![s("Number of jail"), Value::Int(2)]),
                Value::Tuple(vec![s("Jail list"), s("sshd, nginx")]),
                Value::Dict(vec![(s("k"), Value::List(vec![]))]),
                Value::Int(-5),
                Value::Int(1 << 40),
                Value::None,
                Value::Bool(false),
                Value::Float(2.5),
                Value::Tuple(vec![]),
                Value::Tuple(vec![s("a"), s("b"), s("c"), s("d")]),
            ]),
        ]);
        assert_eq!(loads(&dumps(&v)).unwrap(), v);
    }

    #[test]
    fn error_is_python_exception_pickle() {
        // pickle.dumps(Exception("nope"), 2) without the memo opcodes
        let b = dumps(&Value::Error("nope".into()));
        assert_eq!(&b[..2], &[0x80, 2]);
        assert!(b.windows(20).any(|w| w == b"cbuiltins\nException\n"));
        assert_eq!(b.last(), Some(&b'.'));
        assert!(loads(&b).is_err(), "never decoded");
    }

    #[test]
    fn refuses_code_and_garbage() {
        assert!(loads(b"cos\nsystem\n(S'id'\ntR.").is_err()); // GLOBAL / REDUCE
        assert!(loads(&[0x80, 2, b'X', 255, 255, 255, 127]).is_err());
        assert!(loads(&[0x80, 2]).is_err());
        assert!(loads(b"").is_err());
    }
}
