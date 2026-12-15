#ifndef CHOCOLATE_MIDI_H
#define CHOCOLATE_MIDI_H

#include "typedef.h"

/* Unified MIDI output: sends simultaneously to USB MIDI and BLE MIDI */
void chocolate_midi_send_pc(u8 channel, u8 program);
void chocolate_midi_send_cc(u8 channel, u8 cc, u8 value);
void chocolate_midi_send_note(u8 channel, u8 note, u8 velocity);

/* Low-level transport hooks */
int  chocolate_usb_midi_send_pkt(const u8 pkt[4]);
int  chocolate_ble_midi_send_msg(const u8 *msg, u16 len);

#endif /* CHOCOLATE_MIDI_H */
