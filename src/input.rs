use crate::onekvm::HidClient;

const KEY_DOWN: u32 = 0x03;
const KEY_UP: u32 = 0x04;
const MOUSE_ABSOLUTE: u32 = 0x05;
const MOUSE_RELATIVE: u32 = 0x07;
const MOUSE_DOWN: u32 = 0x08;
const MOUSE_UP: u32 = 0x09;
const MOUSE_SCROLL: u32 = 0x0a;
const MULTI_CONTROLLER: u32 = 0x0c;

const CTRL_A: u16 = 0x1000;
const CTRL_B: u16 = 0x2000;
const CTRL_X: u16 = 0x4000;
const CTRL_Y: u16 = 0x8000;
const CTRL_UP: u16 = 0x0001;
const CTRL_DOWN: u16 = 0x0002;
const CTRL_LEFT: u16 = 0x0004;
const CTRL_RIGHT: u16 = 0x0008;
const CTRL_LB: u16 = 0x0100;
const CTRL_RB: u16 = 0x0200;
const CTRL_BACK: u16 = 0x0020;
const CTRL_START: u16 = 0x0010;
const CTRL_LS: u16 = 0x0040;
const CTRL_RS: u16 = 0x0080;
const CTRL_GUIDE: u16 = 0x0400;

pub struct InputState {
    hid: HidClient,
    modifiers: u8,
    keys: Vec<u8>,
    buttons: u16,
    x: u16,
    y: u16,
    gamepad_active: bool,
}

impl InputState {
    pub fn new(hid: HidClient) -> Self {
        Self {
            hid,
            modifiers: 0,
            keys: Vec::new(),
            buttons: 0,
            x: 0,
            y: 0,
            gamepad_active: false,
        }
    }

    pub async fn release(&mut self) {
        if self.modifiers != 0 || !self.keys.is_empty() {
            let _ = self.hid.keyboard(0, &[]).await;
        }
        if self.buttons != 0 {
            let _ = self.hid.absolute_mouse(0, self.x, self.y).await;
        }
        if self.gamepad_active {
            let _ = self
                .hid
                .gamepad(0, controller_hat(0), 128, 128, 128, 128, 0, 0)
                .await;
        }
    }

    pub async fn handle(&mut self, packet: &[u8]) -> std::io::Result<()> {
        let Some((kind, data)) = input_payload(packet) else {
            return Ok(());
        };
        match (kind, data) {
            (KEY_DOWN | KEY_UP, [_, lo, _hi, ..]) if data.len() == 6 => {
                if let Some(key) = vk_to_hid(u16::from(*lo)) {
                    let down = kind == KEY_DOWN;
                    match key {
                        HidKey::Modifier(bit) if down => self.modifiers |= bit,
                        HidKey::Modifier(bit) => self.modifiers &= !bit,
                        HidKey::Usage(usage) => {
                            self.keys.retain(|value| *value != usage);
                            if down && self.keys.len() < 6 {
                                self.keys.push(usage);
                            }
                        }
                    }
                    self.hid.keyboard(self.modifiers, &self.keys).await?;
                }
            }
            (MOUSE_ABSOLUTE, [x1, x2, y1, y2, _, _, w1, w2, h1, h2]) => {
                let scale = |value, bound| {
                    (i32::from(value).clamp(0, i32::from(bound)) * 32767 / i32::from(bound)) as u16
                };
                let (width, height) = (
                    i16::from_be_bytes([*w1, *w2]),
                    i16::from_be_bytes([*h1, *h2]),
                );
                if width <= 0 || height <= 0 {
                    return Ok(());
                }
                self.x = scale(i16::from_be_bytes([*x1, *x2]), width);
                self.y = scale(i16::from_be_bytes([*y1, *y2]), height);
                self.hid
                    .absolute_mouse(self.buttons, self.x, self.y)
                    .await?;
            }
            (MOUSE_RELATIVE, [x1, x2, y1, y2]) => {
                let x = clamp_i8(i16::from_be_bytes([*x1, *x2]));
                let y = clamp_i8(i16::from_be_bytes([*y1, *y2]));
                self.hid.mouse(self.buttons as u8, x, y, 0).await?;
            }
            (MOUSE_DOWN | MOUSE_UP, [button]) => {
                let mask = match button {
                    1 => 1,
                    2 => 4,
                    3 => 2,
                    4 => 8,
                    5 => 16,
                    _ => return Ok(()),
                };
                if kind == MOUSE_DOWN {
                    self.buttons |= mask;
                } else {
                    self.buttons &= !mask;
                }
                self.hid
                    .absolute_mouse(self.buttons, self.x, self.y)
                    .await?;
            }
            (MOUSE_SCROLL, [hi, lo, ..]) if data.len() == 6 => {
                let wheel = clamp_i8(i16::from_be_bytes([*hi, *lo]) / 120);
                self.hid.mouse(self.buttons as u8, 0, 0, wheel).await?;
            }
            (MULTI_CONTROLLER, data) if data.len() == 26 && data[2..4] == [0, 0] => {
                let flags = u16::from_le_bytes([data[8], data[9]]);
                let stick =
                    |index| stick_to_byte(i16::from_le_bytes([data[index], data[index + 1]]));
                self.gamepad_active = true;
                self.hid
                    .gamepad(
                        controller_buttons(flags),
                        controller_hat(flags),
                        stick(12),
                        stick(14),
                        stick(16),
                        stick(18),
                        data[10],
                        data[11],
                    )
                    .await?;
            }
            _ => {}
        }
        Ok(())
    }
}

fn input_payload(packet: &[u8]) -> Option<(u32, &[u8])> {
    let length = u32::from_be_bytes(packet.get(..4)?.try_into().ok()?) as usize;
    let kind = u32::from_le_bytes(packet.get(4..8)?.try_into().ok()?);
    (length == packet.len() - 4).then(|| (kind, &packet[8..]))
}

enum HidKey {
    Modifier(u8),
    Usage(u8),
}

fn controller_buttons(flags: u16) -> u16 {
    let mut buttons = 0_u16;
    if flags & CTRL_A != 0 {
        buttons |= 1 << 0;
    }
    if flags & CTRL_B != 0 {
        buttons |= 1 << 1;
    }
    if flags & CTRL_X != 0 {
        buttons |= 1 << 2;
    }
    if flags & CTRL_Y != 0 {
        buttons |= 1 << 3;
    }
    if flags & CTRL_LB != 0 {
        buttons |= 1 << 4;
    }
    if flags & CTRL_RB != 0 {
        buttons |= 1 << 5;
    }
    if flags & CTRL_LS != 0 {
        buttons |= 1 << 6;
    }
    if flags & CTRL_RS != 0 {
        buttons |= 1 << 7;
    }
    if flags & CTRL_BACK != 0 {
        buttons |= 1 << 8;
    }
    if flags & CTRL_START != 0 {
        buttons |= 1 << 9;
    }
    if flags & CTRL_GUIDE != 0 {
        buttons |= 1 << 10;
    }
    buttons
}

fn controller_hat(flags: u16) -> u8 {
    let up = flags & CTRL_UP != 0;
    let down = flags & CTRL_DOWN != 0;
    let left = flags & CTRL_LEFT != 0;
    let right = flags & CTRL_RIGHT != 0;
    match (up, down, left, right) {
        (true, false, false, false) => 0,
        (true, false, false, true) => 1,
        (false, false, false, true) => 2,
        (false, true, false, true) => 3,
        (false, true, false, false) => 4,
        (false, true, true, false) => 5,
        (false, false, true, false) => 6,
        (true, false, true, false) => 7,
        _ => 8,
    }
}

fn stick_to_byte(value: i16) -> u8 {
    let scaled = (i32::from(value) + 32768) * 255 / 65535;
    scaled.clamp(0, 255) as u8
}

fn clamp_i8(value: i16) -> i8 {
    value.clamp(-127, 127) as i8
}

fn vk_to_hid(vk: u16) -> Option<HidKey> {
    Some(match vk {
        0x10 | 0xA0 => HidKey::Modifier(0x02),
        0xA1 => HidKey::Modifier(0x20),
        0x11 | 0xA2 => HidKey::Modifier(0x01),
        0xA3 => HidKey::Modifier(0x10),
        0x12 | 0xA4 => HidKey::Modifier(0x04),
        0xA5 => HidKey::Modifier(0x40),
        0x5B => HidKey::Modifier(0x08),
        0x5C => HidKey::Modifier(0x80),
        0x08 => HidKey::Usage(0x2a),
        0x09 => HidKey::Usage(0x2b),
        0x0D => HidKey::Usage(0x28),
        0x1B => HidKey::Usage(0x29),
        0x20 => HidKey::Usage(0x2c),
        0x25 => HidKey::Usage(0x50),
        0x26 => HidKey::Usage(0x52),
        0x27 => HidKey::Usage(0x4f),
        0x28 => HidKey::Usage(0x51),
        0x2E => HidKey::Usage(0x4c),
        0x21 => HidKey::Usage(0x4b),
        0x22 => HidKey::Usage(0x4e),
        0x23 => HidKey::Usage(0x4d),
        0x24 => HidKey::Usage(0x4a),
        0x30 => HidKey::Usage(0x27),
        0x31..=0x39 => HidKey::Usage((vk - 0x31) as u8 + 0x1e),
        0x41..=0x5A => HidKey::Usage((vk - 0x41) as u8 + 0x04),
        0x70..=0x7B => HidKey::Usage((vk - 0x70) as u8 + 0x3a),
        0x7C..=0x87 => HidKey::Usage((vk - 0x7C) as u8 + 0x68),
        0xBB => HidKey::Usage(0x2e),
        0xBC => HidKey::Usage(0x36),
        0xBD => HidKey::Usage(0x2d),
        0xBE => HidKey::Usage(0x37),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        controller_buttons, controller_hat, input_payload, CTRL_A, CTRL_RIGHT, CTRL_UP, KEY_DOWN,
    };

    #[test]
    fn maps_controller_layout() {
        assert_eq!(controller_buttons(CTRL_A), 1);
        assert_eq!(controller_hat(CTRL_UP | CTRL_RIGHT), 1);
    }

    #[test]
    fn validates_the_input_payload_length() {
        let packet = [0, 0, 0, 10, 3, 0, 0, 0, 0, b'A', 0x80, 0, 0, 0];
        assert_eq!(input_payload(&packet), Some((KEY_DOWN, &packet[8..])));
        assert!(input_payload(&packet[..13]).is_none());
    }
}
