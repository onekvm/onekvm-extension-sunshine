use crate::onekvm::HidClient;

const PACKET_MOUSE_MOVE: u32 = 0x00000008;
const PACKET_MOUSE_MOVE_REL: u32 = 0x00000007;
const PACKET_MOUSE_BUTTON: u32 = 0x00000005;
const PACKET_MOUSE_SCROLL: u32 = 0x00000009;
const PACKET_KEYBOARD: u32 = 0x0000000A;
const PACKET_MULTI_CONTROLLER: u32 = 0x0000001E;

const KEY_DOWN: u8 = 0x03;
const MOUSE_DOWN: u8 = 0x06;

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
        }
    }

    pub async fn handle(&mut self, packet: &[u8]) -> std::io::Result<()> {
        if packet.len() < 4 {
            return Ok(());
        }
        let kind = u32::from_le_bytes(packet[0..4].try_into().unwrap());
        match kind {
            PACKET_MOUSE_MOVE if packet.len() >= 8 => {
                self.x = scale_abs(i16::from_le_bytes(packet[4..6].try_into().unwrap()));
                self.y = scale_abs(i16::from_le_bytes(packet[6..8].try_into().unwrap()));
                self.hid.absolute_mouse(self.buttons, self.x, self.y).await
            }
            PACKET_MOUSE_MOVE_REL if packet.len() >= 8 => {
                let x = clamp_i8(i16::from_le_bytes(packet[4..6].try_into().unwrap()));
                let y = clamp_i8(i16::from_le_bytes(packet[6..8].try_into().unwrap()));
                self.hid.mouse(self.buttons as u8, x, y, 0).await
            }
            PACKET_MOUSE_BUTTON if packet.len() >= 6 => {
                let action = packet[4];
                let button = packet[5];
                let mask = match button {
                    1 => 1_u16,
                    2 => 4,
                    3 => 2,
                    4 => 8,
                    5 => 16,
                    _ => 0,
                };
                if action == MOUSE_DOWN {
                    self.buttons |= mask;
                } else {
                    self.buttons &= !mask;
                }
                self.hid.absolute_mouse(self.buttons, self.x, self.y).await
            }
            PACKET_MOUSE_SCROLL if packet.len() >= 6 => {
                let wheel = clamp_i8(i16::from_le_bytes(packet[4..6].try_into().unwrap()) / 120);
                self.hid.mouse(0, 0, 0, wheel).await
            }
            PACKET_KEYBOARD if packet.len() >= 8 => {
                let down = packet[4] == KEY_DOWN;
                let vk = u16::from_le_bytes(packet[5..7].try_into().unwrap());
                if let Some(hid) = vk_to_hid(vk) {
                    match hid {
                        HidKey::Modifier(bit) => {
                            if down {
                                self.modifiers |= bit;
                            } else {
                                self.modifiers &= !bit;
                            }
                        }
                        HidKey::Usage(usage) => {
                            self.keys.retain(|value| *value != usage);
                            if down && self.keys.len() < 6 {
                                self.keys.push(usage);
                            }
                        }
                    }
                    self.hid.keyboard(self.modifiers, &self.keys).await?;
                }
                Ok(())
            }
            PACKET_MULTI_CONTROLLER if packet.len() >= 20 => {
                let flags = u16::from_le_bytes(packet[12..14].try_into().unwrap());
                let lt = packet[14];
                let rt = packet[15];
                let lx = stick_to_byte(i16::from_le_bytes(packet[16..18].try_into().unwrap()));
                let ly = stick_to_byte(i16::from_le_bytes(packet[18..20].try_into().unwrap()));
                let rx = if packet.len() >= 22 {
                    stick_to_byte(i16::from_le_bytes(packet[20..22].try_into().unwrap()))
                } else {
                    128
                };
                let ry = if packet.len() >= 24 {
                    stick_to_byte(i16::from_le_bytes(packet[22..24].try_into().unwrap()))
                } else {
                    128
                };
                self.hid
                    .gamepad(controller_buttons(flags), controller_hat(flags), lx, ly, rx, ry, lt, rt)
                    .await
            }
            _ => Ok(()),
        }
    }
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

fn scale_abs(value: i16) -> u16 {
    ((i32::from(value) + 32768) * 32767 / 65535).clamp(0, 32767) as u16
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
        0xBB => HidKey::Usage(0x2e),
        0xBC => HidKey::Usage(0x36),
        0xBD => HidKey::Usage(0x2d),
        0xBE => HidKey::Usage(0x37),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::{controller_buttons, controller_hat, CTRL_A, CTRL_RIGHT, CTRL_UP};

    #[test]
    fn maps_controller_layout() {
        assert_eq!(controller_buttons(CTRL_A), 1);
        assert_eq!(controller_hat(CTRL_UP | CTRL_RIGHT), 1);
    }
}
