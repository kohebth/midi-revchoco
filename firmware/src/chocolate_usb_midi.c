/*
 * ChocolateFW USB MIDI 1.0 composite class driver for Jieli AC636N (BR25).
 *
 * Registers Audio Control (Interface 1) + MIDI Streaming (Interface 2) right
 * after Custom HID OTA (Interface 0, EP4 IN/OUT) on the same 4d4a:4155 device
 * so Linux ALSA snd-usb-audio exposes /dev/snd/midiC*D0 while /dev/hidraw0
 * remains permanently available for one-command USB HID OTA flashing.
 */
#include "app_config.h"
#include "os/os_api.h"
#include "usb/device/usb_stack.h"
#include "usb/usb_config.h"
#include "chocolate_midi.h"

#if TCFG_USB_CUSTOM_HID_ENABLE

#define CHOC_MIDI_EP_IN       1
#define CHOC_MIDI_EP_OUT      1
#define CHOC_MIDI_MAXP        64

static u8 *s_midi_ep_buf = NULL;
static volatile u8 s_midi_ready = 0;

/* Standard USB MIDI 1.0 Composite Descriptor (AC iface + MS iface = 92 bytes) */
static const u8 s_usb_midi_desc[92] = {
    /* 1. Standard Audio Control Interface Descriptor (9 bytes) */
    0x09,       /* bLength */
    0x04,       /* bDescriptorType: INTERFACE */
    0x01,       /* bInterfaceNumber (patched dynamically) */
    0x00,       /* bAlternateSetting */
    0x00,       /* bNumEndpoints */
    0x01,       /* bInterfaceClass: AUDIO */
    0x01,       /* bInterfaceSubClass: AUDIO_CONTROL */
    0x00,       /* bInterfaceProtocol */
    0x00,       /* iInterface */

    /* 2. Class-Specific AC Interface Header Descriptor (9 bytes) */
    0x09,       /* bLength */
    0x24,       /* bDescriptorType: CS_INTERFACE */
    0x01,       /* bDescriptorSubtype: HEADER */
    0x00, 0x01, /* bcdADC: 1.00 */
    0x09, 0x00, /* wTotalLength: 9 */
    0x01,       /* bInCollection: 1 streaming interface */
    0x02,       /* baInterfaceNr(1) (patched dynamically) */

    /* 3. Standard MIDI Streaming Interface Descriptor (9 bytes) */
    0x09,       /* bLength */
    0x04,       /* bDescriptorType: INTERFACE */
    0x02,       /* bInterfaceNumber (patched dynamically) */
    0x00,       /* bAlternateSetting */
    0x02,       /* bNumEndpoints: Bulk OUT + Bulk IN */
    0x01,       /* bInterfaceClass: AUDIO */
    0x03,       /* bInterfaceSubClass: MIDI_STREAMING */
    0x00,       /* bInterfaceProtocol */
    0x00,       /* iInterface */

    /* 4. Class-Specific MS Interface Header Descriptor (7 bytes) */
    0x07,       /* bLength */
    0x24,       /* bDescriptorType: CS_INTERFACE */
    0x01,       /* bDescriptorSubtype: MS_HEADER */
    0x00, 0x01, /* bcdMSC: 1.00 */
    0x41, 0x00, /* wTotalLength: 65 bytes (CS header + 4 jacks + 2 EPs + 2 CS EPs) */

    /* 5. MIDI IN Jack Descriptor (Embedded, ID=1) (6 bytes) */
    0x06, 0x24, 0x02, 0x01, 0x01, 0x00,

    /* 6. MIDI IN Jack Descriptor (External, ID=2) (6 bytes) */
    0x06, 0x24, 0x02, 0x02, 0x02, 0x00,

    /* 7. MIDI OUT Jack Descriptor (Embedded, ID=3, connected to Jack 2) (9 bytes) */
    0x09, 0x24, 0x03, 0x01, 0x03, 0x01, 0x02, 0x01, 0x00,

    /* 8. MIDI OUT Jack Descriptor (External, ID=4, connected to Jack 1) (9 bytes) */
    0x09, 0x24, 0x03, 0x02, 0x04, 0x01, 0x01, 0x01, 0x00,

    /* 9. Standard Bulk OUT Endpoint Descriptor (EP1 OUT) (9 bytes) */
    0x09, 0x05,
    CHOC_MIDI_EP_OUT,              /* bEndpointAddress: EP1 OUT */
    0x02,                          /* bmAttributes: Bulk */
    CHOC_MIDI_MAXP, 0x00,          /* wMaxPacketSize: 64 */
    0x00, 0x00, 0x00,              /* bInterval, bRefresh, bSynchAddress */

    /* 10. Class-Specific MS Bulk OUT Endpoint Descriptor (5 bytes) */
    0x05, 0x25, 0x01, 0x01, 0x01,  /* bNumEmbMIDIJack=1, baAssocJackID=1 */

    /* 11. Standard Bulk IN Endpoint Descriptor (EP1 IN) (9 bytes) */
    0x09, 0x05,
    (u8)(USB_DIR_IN | CHOC_MIDI_EP_IN), /* bEndpointAddress: EP1 IN */
    0x02,                          /* bmAttributes: Bulk */
    CHOC_MIDI_MAXP, 0x00,          /* wMaxPacketSize: 64 */
    0x00, 0x00, 0x00,

    /* 12. Class-Specific MS Bulk IN Endpoint Descriptor (5 bytes) */
    0x05, 0x25, 0x01, 0x01, 0x03,  /* bNumEmbMIDIJack=1, baAssocJackID=3 */
};

static void chocolate_usb_midi_rx_isr(struct usb_device_t *usb_device, u32 ep)
{
    const usb_dev usb_id = usb_device2id(usb_device);
    u8 rx_buf[CHOC_MIDI_MAXP];
    (void)ep;
    (void)usb_g_bulk_read(usb_id, CHOC_MIDI_EP_OUT, rx_buf, CHOC_MIDI_MAXP, 0);
}

static void chocolate_usb_midi_ep_init(struct usb_device_t *usb_device, u32 itf)
{
    const usb_dev usb_id = usb_device2id(usb_device);
    (void)itf;
    if (!s_midi_ep_buf) {
        return;
    }
    usb_g_ep_config(usb_id, CHOC_MIDI_EP_IN | USB_DIR_IN, USB_ENDPOINT_XFER_BULK,
                    0, s_midi_ep_buf, CHOC_MIDI_MAXP);
    usb_g_set_intr_hander(usb_id, CHOC_MIDI_EP_OUT | USB_DIR_OUT, chocolate_usb_midi_rx_isr);
    usb_g_ep_config(usb_id, CHOC_MIDI_EP_OUT | USB_DIR_OUT, USB_ENDPOINT_XFER_BULK,
                    1, s_midi_ep_buf + CHOC_MIDI_MAXP, CHOC_MIDI_MAXP);
    usb_enable_ep(usb_id, CHOC_MIDI_EP_OUT);
    s_midi_ready = 1;
}

static u32 chocolate_usb_midi_itf_handler(struct usb_device_t *usb_device, struct usb_ctrlrequest *req)
{
    (void)usb_device;
    (void)req;
    return 0;
}

u32 chocolate_usb_midi_register(usb_dev usb_id)
{
    if (!s_midi_ep_buf) {
        s_midi_ep_buf = usb_alloc_ep_dmabuffer(usb_id, CHOC_MIDI_EP_IN | USB_DIR_IN,
                                               CHOC_MIDI_MAXP * 2);
    }
    s_midi_ready = 0;
    return 0;
}

u32 chocolate_usb_midi_desc_config(const usb_dev usb_id, u8 *ptr, u32 *cur_itf_num)
{
    u8 ac_itf = (u8)(*cur_itf_num);
    u8 ms_itf = (u8)(*cur_itf_num + 1);

    memcpy(ptr, s_usb_midi_desc, sizeof(s_usb_midi_desc));
    ptr[2]  = ac_itf;  /* AC bInterfaceNumber */
    ptr[17] = ms_itf;  /* CS-AC baInterfaceNr(1) */
    ptr[20] = ms_itf;  /* MS bInterfaceNumber */

    usb_set_interface_hander(usb_id, ac_itf, chocolate_usb_midi_itf_handler);
    usb_set_interface_hander(usb_id, ms_itf, chocolate_usb_midi_itf_handler);
    usb_set_reset_hander(usb_id, ms_itf, chocolate_usb_midi_ep_init);

    *cur_itf_num = *cur_itf_num + 2;
    return sizeof(s_usb_midi_desc);
}

int chocolate_usb_midi_send_pkt(const u8 pkt[4])
{
    if (!s_midi_ready || !pkt) {
        return -1;
    }
    return (int)usb_g_bulk_write(0, CHOC_MIDI_EP_IN, pkt, 4);
}

/* Unified MIDI dispatch (USB MIDI + BLE MIDI) */
void chocolate_midi_send_pc(u8 channel, u8 program)
{
    u8 status = (u8)(0xC0 | (channel & 0x0F));
    u8 val = (u8)(program & 0x7F);
    u8 usb_pkt[4] = {0x0C, status, val, 0x00};
    u8 ble_msg[2] = {status, val};
    chocolate_usb_midi_send_pkt(usb_pkt);
    chocolate_ble_midi_send_msg(ble_msg, sizeof(ble_msg));
}

void chocolate_midi_send_cc(u8 channel, u8 cc, u8 value)
{
    u8 status = (u8)(0xB0 | (channel & 0x0F));
    u8 d1 = (u8)(cc & 0x7F);
    u8 d2 = (u8)(value & 0x7F);
    u8 usb_pkt[4] = {0x0B, status, d1, d2};
    u8 ble_msg[3] = {status, d1, d2};
    chocolate_usb_midi_send_pkt(usb_pkt);
    chocolate_ble_midi_send_msg(ble_msg, sizeof(ble_msg));
}

void chocolate_midi_send_note(u8 channel, u8 note, u8 velocity)
{
    u8 is_on = velocity > 0;
    u8 status = (u8)((is_on ? 0x90 : 0x80) | (channel & 0x0F));
    u8 d1 = (u8)(note & 0x7F);
    u8 d2 = (u8)(velocity & 0x7F);
    u8 usb_pkt[4] = {(u8)(is_on ? 0x09 : 0x08), status, d1, d2};
    u8 ble_msg[3] = {status, d1, d2};
    chocolate_usb_midi_send_pkt(usb_pkt);
    chocolate_ble_midi_send_msg(ble_msg, sizeof(ble_msg));
}

#endif /* TCFG_USB_CUSTOM_HID_ENABLE */
