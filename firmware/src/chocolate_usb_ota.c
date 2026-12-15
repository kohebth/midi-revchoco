/*
 * ChocolateFW USB HID OTA bridge for Jieli AC636N (BR25).
 *
 * Implements the JL..0xED 64-byte HID report transport over CUSTOM_HID_CLASS
 * (matching tools/jl_flash/hid_ota.py and Jieli's ota_dg_central.c) and routes
 * RCSP auth + OTA frames into JL_rcsp (RCSP_HID / USB_HID_UPDATA) while keeping
 * BLE RCSP OTA active by default at boot.
 *
 * NOTE: custom_hid_rx_data invokes the rx_hook from USB EP_OUT IRQ context.
 * We only enqueue raw 64-byte reports in the ISR and drain/process them from
 * a 2ms sys_timer callback in app_core task context so RCSP and USB TX never
 * execute inside an interrupt handler.
 */
#include "app_config.h"
#include "os/os_api.h"
#include "system/timer.h"
#include "usb/device/custom_hid.h"
#include "btstack/third_party/common/btstack_3th_protocol_user.h"
#include "rcsp_bluetooth.h"
#include "rcsp_hid_inter.h"

#if TCFG_USB_CUSTOM_HID_ENABLE

#define CHOC_HID_REPORT_SIZE  64
#define CHOC_HID_HDR_SIZE     7
#define CHOC_HID_TAIL         0xED
#define CHOC_HID_MAX_PAYLOAD  600
#define CHOC_RX_RING_SLOTS    16
#define CHOC_RX_RING_MASK     (CHOC_RX_RING_SLOTS - 1)

extern void rcsp_dev_select_v1(u8 type);
extern void usb_start(void);

static const char s_chocolate_fw_tag[] __attribute__((used)) = "ChocolateFW_005";

static u8 s_ring_data[CHOC_RX_RING_SLOTS][CHOC_HID_REPORT_SIZE];
static u8 s_ring_len[CHOC_RX_RING_SLOTS];
static volatile u32 s_ring_head = 0;
static volatile u32 s_ring_tail = 0;

static u8 s_rx_buf[CHOC_HID_MAX_PAYLOAD + 64];
static u16 s_rx_expected = 0;
static u16 s_rx_have = 0;
static u8 s_tx_buf[CHOC_HID_MAX_PAYLOAD + 64];

static void chocolate_hid_send_frame(u8 channel_byte, const u8 *data, u16 len, u8 sub_type)
{
    if (len > CHOC_HID_MAX_PAYLOAD) {
        return;
    }
    u16 inner_len = len + 1;
    u16 total = CHOC_HID_HDR_SIZE + len + 1;
    u16 padded = ((total + CHOC_HID_REPORT_SIZE - 1) / CHOC_HID_REPORT_SIZE) * CHOC_HID_REPORT_SIZE;
    memset(s_tx_buf, 0, padded);

    s_tx_buf[0] = 'J';
    s_tx_buf[1] = 'L';
    s_tx_buf[2] = channel_byte;
    s_tx_buf[3] = 0x00;
    s_tx_buf[4] = (u8)(inner_len >> 8);
    s_tx_buf[5] = (u8)(inner_len & 0xFF);
    s_tx_buf[6] = sub_type;
    if (data && len > 0) {
        memcpy(&s_tx_buf[CHOC_HID_HDR_SIZE], data, len);
    }
    s_tx_buf[CHOC_HID_HDR_SIZE + len] = CHOC_HID_TAIL;

    for (u16 off = 0; off < padded; off += CHOC_HID_REPORT_SIZE) {
        custom_hid_tx_data(0, &s_tx_buf[off], CHOC_HID_REPORT_SIZE);
    }
}

/* Called by rcsp_hid_inter.c when JL_rcsp sends an auth or RCSP packet over USB HID */
void dongle_send_data_to_pc_3(u8 *data, u16 len)
{
    chocolate_hid_send_frame(0x20, data, len, 0x00);
}

/* Runs in app_core task context */
static void chocolate_hid_process_report(const u8 *buf, u32 len)
{
    if (!buf || len < CHOC_HID_HDR_SIZE) {
        return;
    }

    if (s_rx_expected > 0) {
        u32 room = sizeof(s_rx_buf) - s_rx_have;
        u32 take = len < room ? len : room;
        memcpy(&s_rx_buf[s_rx_have], buf, take);
        s_rx_have += (u16)take;
        if (s_rx_have >= (u16)(s_rx_expected + 1)) {
            u16 pay_len = s_rx_expected;
            u8 tail = s_rx_buf[pay_len];
            s_rx_expected = 0;
            s_rx_have = 0;
            if (tail == CHOC_HID_TAIL) {
                rcsp_hid_recieve(NULL, s_rx_buf, pay_len);
            }
        }
        return;
    }

    if (buf[0] != 'J' || buf[1] != 'L') {
        return;
    }

    u8 ch = buf[2];
    u16 inner_len = ((u16)buf[4] << 8) | buf[5];
    u8 sub = buf[6];
    if (inner_len == 0) {
        return;
    }
    u16 pay_len = inner_len - 1;

    /* HID preparation reset (channel 0, sub_type 1) -> ensure RCSP initialized, switch to HID, reply on ch 1 */
    if (ch == 0x00 && sub == 0x01) {
        s_rx_expected = 0;
        s_rx_have = 0;
        rcsp_init();
        rcsp_dev_select_v1(RCSP_HID);
        chocolate_hid_send_frame(0x10, NULL, 0, 0x01);
        return;
    }

    if (ch != 0x20 || pay_len > CHOC_HID_MAX_PAYLOAD) {
        return;
    }

    if (pay_len <= 0x38) {
        if ((u32)(CHOC_HID_HDR_SIZE + pay_len) < len && buf[CHOC_HID_HDR_SIZE + pay_len] == CHOC_HID_TAIL) {
            rcsp_hid_recieve(NULL, (u8 *)&buf[CHOC_HID_HDR_SIZE], pay_len);
        }
        return;
    }

    u32 first_take = len - CHOC_HID_HDR_SIZE;
    if (first_take > sizeof(s_rx_buf)) {
        return;
    }
    memcpy(s_rx_buf, &buf[CHOC_HID_HDR_SIZE], first_take);
    s_rx_expected = pay_len;
    s_rx_have = (u16)first_take;
}

static void chocolate_hid_poll(void *priv)
{
    (void)priv;
    while (s_ring_tail != s_ring_head) {
        u32 idx = s_ring_tail & CHOC_RX_RING_MASK;
        u8 local_buf[CHOC_HID_REPORT_SIZE];
        u8 local_len = s_ring_len[idx];
        memcpy(local_buf, s_ring_data[idx], local_len);
        s_ring_tail++;
        chocolate_hid_process_report(local_buf, local_len);
    }
}

/* Runs in USB EP_OUT IRQ context: enqueue only, zero blocking calls */
static void chocolate_hid_rx_handler(void *priv, u8 *buf, u32 len)
{
    (void)priv;
    if (!buf || len == 0) {
        return;
    }
    if ((s_ring_head - s_ring_tail) >= CHOC_RX_RING_SLOTS) {
        return;
    }
    if (len > CHOC_HID_REPORT_SIZE) {
        len = CHOC_HID_REPORT_SIZE;
    }
    u32 idx = s_ring_head & CHOC_RX_RING_MASK;
    memcpy(s_ring_data[idx], buf, len);
    s_ring_len[idx] = (u8)len;
    s_ring_head++;
}

void chocolate_usb_ota_init(void)
{
    s_ring_head = 0;
    s_ring_tail = 0;
    sys_timer_add(NULL, chocolate_hid_poll, 20);
    usb_start();
    custom_hid_set_rx_hook(NULL, chocolate_hid_rx_handler);
}

#endif /* TCFG_USB_CUSTOM_HID_ENABLE */
