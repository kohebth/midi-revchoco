/*
 * ChocolateFW hardware driver for M-VAVE Chocolate / SINCO FootCtrl (AC636N).
 *
 * Drives the verified board peripherals recovered from FootCtrl_051:
 *  - 2x 7-segment display via 8-bit shift register (PB05 CLK, PB06 DATA active-LOW,
 *    PB01 Digit0/Right EN, PB07 Digit1/Left EN), multiplexed at 5 ms (100 Hz/digit)
 *  - Status / BLE LED on PA00 (active HIGH; blinks 400 ms when idle, solid when connected)
 *  - 4 active-LOW footswitches (PB03=A, PB02=B, PA02=C, PA03=D) with 20 ms debounce,
 *    1000 ms long-press, and A+B / C+D bank combos
 *  - Expression pedal 10-bit ADC on PC02 (AD_CH_PC2) with hysteresis -> MIDI CC 11
 *
 * Architecture:
 *  - 5 ms sys_hi_timer ISR handles display multiplexing, status LED, and switch
 *    debounce, enqueueing logical switch events into a lock-free ring buffer.
 *  - 20 ms sys_timer task callback (app_core context) drains switch events and
 *    samples the expression pedal ADC, dispatching USB MIDI + BLE MIDI safely.
 */
#include "app_config.h"
#include "asm/gpio.h"
#include "asm/adc_api.h"
#include "system/timer.h"
#include "chocolate_hw.h"
#include "chocolate_midi.h"

/* Exact 7-segment glyph tables from FootCtrl_051 (0x01E16784, 0x01E169F8) */
static const u8 s_font_digits[10] = {
    0xCF, 0x0C, 0x5B, 0x5D, 0x9C, 0xD5, 0xD7, 0x4C, 0xDF, 0xDD,
};

static const u8 s_font_letters[26] = {
    0xDE, 0x97, 0xC3, 0x1F, 0xD3, 0xD2, 0xDD, 0x96, 0x04, 0x0D,
    0x00, 0x83, 0x00, 0x16, 0x17, 0xDA, 0xDC, 0x12, 0xD5, 0x93,
    0x07, 0x00, 0x00, 0x00, 0x9C, 0x00,
};

static const u32 s_sw_pins[4] = {
    CHOC_PIN_SW_A,
    CHOC_PIN_SW_B,
    CHOC_PIN_SW_C,
    CHOC_PIN_SW_D,
};

static volatile u16 s_disp_target = 0;      /* high byte = left (DIG1), low byte = right (DIG0) */
static volatile u16 s_disp_active = 0;
static volatile u8  s_disp_blink_period = 0;
static u8           s_disp_blink_cnt = 0;
static u8           s_disp_digit = 0;

static volatile u8  s_led_connected = 0;
static u8           s_led_blink_cnt = 0;
static volatile u8  s_rescue_mode = 0;

typedef struct {
    u8 cnt;
    u8 state; /* 0=idle, 1=pressed, 2=long_pressed, 4=combo_consumed */
} sw_debounce_t;

static sw_debounce_t s_sw[4];

/* Lock-free ISR -> app_core event queue for footswitches */
#define SW_EVT_Q_SIZE 16
#define SW_EVT_Q_MASK (SW_EVT_Q_SIZE - 1)
static u8 s_evt_sw[SW_EVT_Q_SIZE];
static u8 s_evt_type[SW_EVT_Q_SIZE];
static volatile u32 s_evt_head = 0;
static volatile u32 s_evt_tail = 0;

/* Runtime controller state (MIDI Channel 1, Banks 1..8, CC 80..83 toggles, CC 11 exp) */
static u8 s_bank = 1;
static u8 s_active_sw = 0;
static u8 s_cc_toggle[4] = {0, 0, 0, 0};

/* Expression pedal ADC state */
static u16 s_exp_adc_filtered = 0xFFFF;
static u8  s_exp_settle_cnt = 0;
static u8  s_exp_last_cc = 0xFF;

static u8 char_to_7seg(char ch)
{
    if (ch >= '0' && ch <= '9') {
        return s_font_digits[ch - '0'];
    }
    if (ch >= 'A' && ch <= 'Z') {
        return s_font_letters[ch - 'A'];
    }
    if (ch >= 'a' && ch <= 'z') {
        return s_font_letters[ch - 'a'];
    }
    if (ch == '-') {
        return CHOC_SEG_G;
    }
    return 0x00;
}

void chocolate_display_set_raw(u8 left_mask, u8 right_mask, u8 blink_period_ticks)
{
    s_disp_target = ((u16)left_mask << 8) | (u16)right_mask;
    s_disp_blink_period = blink_period_ticks;
    s_disp_blink_cnt = 0;
    s_disp_active = s_disp_target;
}

void chocolate_display_set_chars(char left, char right, u8 blink_period_ticks)
{
    chocolate_display_set_raw(char_to_7seg(left), char_to_7seg(right), blink_period_ticks);
}

void chocolate_led_set_connected(u8 connected)
{
    s_led_connected = connected ? 1 : 0;
}

u8 chocolate_hw_is_rescue_mode(void)
{
    return s_rescue_mode;
}

static void chocolate_update_display(u8 blink)
{
    static const char sw_chars[4] = {'A', 'B', 'C', 'D'};
    char left = (char)('0' + s_bank);
    char right = sw_chars[s_active_sw & 3];
    chocolate_display_set_chars(left, right, blink);
}

static void enqueue_sw_event(u8 sw, choc_sw_event_t evt)
{
    if ((s_evt_head - s_evt_tail) >= SW_EVT_Q_SIZE) {
        return;
    }
    u32 idx = s_evt_head & SW_EVT_Q_MASK;
    s_evt_sw[idx] = sw;
    s_evt_type[idx] = (u8)evt;
    s_evt_head++;
}

/* Task context (20 ms): process footswitch MIDI + expression pedal ADC */
static void chocolate_hw_task_20ms(void *priv)
{
    (void)priv;

    /* 1. Drain footswitch events and send USB + BLE MIDI */
    while (s_evt_tail != s_evt_head) {
        u32 idx = s_evt_tail & SW_EVT_Q_MASK;
        u8 sw = s_evt_sw[idx] & 3;
        choc_sw_event_t evt = (choc_sw_event_t)s_evt_type[idx];
        s_evt_tail++;

        if (evt == CHOC_SW_EVT_COMBO_AB) {
            s_bank = (s_bank > 1) ? (u8)(s_bank - 1) : 8;
            chocolate_update_display(0);
        } else if (evt == CHOC_SW_EVT_COMBO_CD) {
            s_bank = (s_bank < 8) ? (u8)(s_bank + 1) : 1;
            chocolate_update_display(0);
        } else if (evt == CHOC_SW_EVT_PRESS) {
            s_active_sw = sw;
            chocolate_update_display(0);
            u8 pc = (u8)((s_bank - 1) * 4 + sw);
            chocolate_midi_send_pc(0, pc);
        } else if (evt == CHOC_SW_EVT_LONG_PRESS) {
            s_active_sw = sw;
            s_cc_toggle[sw] = s_cc_toggle[sw] ? 0 : 127;
            chocolate_update_display(s_cc_toggle[sw] ? 40 : 0);
            chocolate_midi_send_cc(0, (u8)(80 + sw), s_cc_toggle[sw]);
        }
    }

    /* 2. Sample Expression Pedal on PC02 (AD_CH_PC2) with hysteresis -> MIDI CC 11 */
    u32 raw = adc_get_value(AD_CH_PC2);
    if (raw <= 1023) {
        if (s_exp_adc_filtered == 0xFFFF) {
            s_exp_adc_filtered = (u16)raw;
            s_exp_last_cc = (u8)(0x7F - ((raw >> 3) & 0x7F));
        } else {
            int diff = (int)raw - (int)s_exp_adc_filtered;
            if (diff < -6 || diff > 6) {
                s_exp_settle_cnt++;
                if (s_exp_settle_cnt >= 3) {
                    s_exp_settle_cnt = 0;
                    s_exp_adc_filtered = (u16)raw;
                    u8 cc_val = (u8)(0x7F - ((raw >> 3) & 0x7F));
                    if (cc_val != s_exp_last_cc) {
                        s_exp_last_cc = cc_val;
                        chocolate_midi_send_cc(0, 11, cc_val);
                    }
                }
            } else {
                s_exp_settle_cnt = 0;
            }
        }
    }
}

/* 5 ms hardware timer ISR: 7-seg multiplex + status LED + footswitch debounce */
static void chocolate_hw_scan_5ms(void *priv)
{
    (void)priv;

    /* 1. Blank both digit commons before shifting */
    gpio_direction_output(CHOC_PIN_DIG0_EN, 0);
    gpio_direction_output(CHOC_PIN_DIG1_EN, 0);

    /* 2. Shift out 8 segment bits (active-LOW) for the current digit */
    u8 digit = s_disp_digit;
    s_disp_digit = digit ? 0 : 1;
    u16 disp = s_disp_active;
    u8 shift_base = digit ? 8 : 0;

    for (u8 bit = 0; bit < 8; bit++) {
        gpio_direction_output(CHOC_PIN_SR_CLK, 0);
        u8 seg_on = (disp & (1U << (shift_base + bit))) ? 1 : 0;
        gpio_direction_output(CHOC_PIN_SR_DATA, seg_on ? 0 : 1);
        gpio_direction_output(CHOC_PIN_SR_CLK, 1);
    }
    gpio_direction_output(CHOC_PIN_SR_CLK, 0);

    /* 3. Enable the active digit common */
    if (digit == 0) {
        gpio_direction_output(CHOC_PIN_DIG0_EN, 1);
    } else {
        gpio_direction_output(CHOC_PIN_DIG1_EN, 1);
    }

    /* 4. Handle display blink counter */
    if (s_disp_blink_period == 0) {
        s_disp_active = s_disp_target;
    } else {
        s_disp_blink_cnt++;
        if (s_disp_blink_cnt >= s_disp_blink_period) {
            s_disp_blink_cnt = 0;
        }
        s_disp_active = (s_disp_blink_cnt <= (s_disp_blink_period >> 1)) ? s_disp_target : 0;
    }

    /* 5. Status LED on PA00 (fast 150 ms blink in rescue mode, 400 ms idle, solid connected) */
    if (s_rescue_mode) {
        s_led_blink_cnt++;
        if (s_led_blink_cnt >= 30) {
            s_led_blink_cnt = 0;
        }
        gpio_direction_output(CHOC_PIN_STATUS_LED, (s_led_blink_cnt < 15) ? 1 : 0);
        return; /* Safe-mode OTA: skip switch scanning so nothing interferes with flashing */
    }
    if (s_led_connected) {
        s_led_blink_cnt = 0;
        gpio_direction_output(CHOC_PIN_STATUS_LED, 1);
    } else {
        s_led_blink_cnt++;
        if (s_led_blink_cnt >= 80) {
            s_led_blink_cnt = 0;
        }
        gpio_direction_output(CHOC_PIN_STATUS_LED, (s_led_blink_cnt > 29) ? 1 : 0);
    }

    /* 6. Scan 4 active-LOW footswitches (20 ms debounce, 1000 ms long press, A+B / C+D combos) */
    u8 raw_mask = 0;
    for (u8 i = 0; i < 4; i++) {
        if (gpio_read(s_sw_pins[i])) {
            raw_mask |= (u8)(1U << i);
        }
    }

    if (s_sw[0].state == 1 && s_sw[1].state == 1) {
        s_sw[0].state = 4;
        s_sw[1].state = 4;
        enqueue_sw_event(0, CHOC_SW_EVT_COMBO_AB);
    }
    if (s_sw[2].state == 1 && s_sw[3].state == 1) {
        s_sw[2].state = 4;
        s_sw[3].state = 4;
        enqueue_sw_event(2, CHOC_SW_EVT_COMBO_CD);
    }

    for (u8 i = 0; i < 4; i++) {
        u8 pressed = ((raw_mask & (1U << i)) == 0) ? 1 : 0;
        if (pressed) {
            if (s_sw[i].state == 0) {
                s_sw[i].cnt++;
                if (s_sw[i].cnt >= 4) { /* 20 ms */
                    s_sw[i].state = 1;
                    s_sw[i].cnt = 0;
                    enqueue_sw_event(i, CHOC_SW_EVT_PRESS);
                }
            } else if (s_sw[i].state == 1) {
                s_sw[i].cnt++;
                if (s_sw[i].cnt >= 200) { /* 1000 ms */
                    s_sw[i].state = 2;
                    s_sw[i].cnt = 0;
                    enqueue_sw_event(i, CHOC_SW_EVT_LONG_PRESS);
                }
            } else {
                s_sw[i].cnt = 0;
            }
        } else {
            if (s_sw[i].state == 0) {
                s_sw[i].cnt = 0;
            } else {
                s_sw[i].cnt++;
                if (s_sw[i].cnt >= 4) { /* 20 ms release debounce */
                    u8 prev = s_sw[i].state;
                    s_sw[i].state = 0;
                    s_sw[i].cnt = 0;
                    if (prev == 1) {
                        enqueue_sw_event(i, CHOC_SW_EVT_RELEASE);
                    } else if (prev == 2) {
                        enqueue_sw_event(i, CHOC_SW_EVT_LONG_RELEASE);
                    }
                }
            }
        }
    }
}

void chocolate_hw_init(void)
{
    /* Configure 7-segment display pins */
    gpio_set_pull_up(CHOC_PIN_DIG0_EN, 0);
    gpio_set_pull_down(CHOC_PIN_DIG0_EN, 0);
    gpio_direction_output(CHOC_PIN_DIG0_EN, 0);

    gpio_set_pull_up(CHOC_PIN_DIG1_EN, 0);
    gpio_set_pull_down(CHOC_PIN_DIG1_EN, 0);
    gpio_direction_output(CHOC_PIN_DIG1_EN, 0);

    gpio_set_pull_up(CHOC_PIN_SR_CLK, 0);
    gpio_set_pull_down(CHOC_PIN_SR_CLK, 0);
    gpio_direction_output(CHOC_PIN_SR_CLK, 0);

    gpio_set_pull_up(CHOC_PIN_SR_DATA, 0);
    gpio_set_pull_down(CHOC_PIN_SR_DATA, 0);
    gpio_direction_output(CHOC_PIN_SR_DATA, 1);

    /* Configure Status LED */
    gpio_set_pull_up(CHOC_PIN_STATUS_LED, 0);
    gpio_set_pull_down(CHOC_PIN_STATUS_LED, 0);
    gpio_direction_output(CHOC_PIN_STATUS_LED, 0);

    /* Configure 4 active-LOW footswitches with internal pull-ups */
    for (u8 i = 0; i < 4; i++) {
        gpio_set_die(s_sw_pins[i], 1);
        gpio_set_pull_down(s_sw_pins[i], 0);
        gpio_set_pull_up(s_sw_pins[i], 1);
        gpio_direction_input(s_sw_pins[i]);
        s_sw[i].cnt = 0;
        s_sw[i].state = 0;
    }

    /* Check if Footswitch A (PB03) is held LOW at power-on -> Safe-Mode OTA Rescue ("UP") */
    u8 rescue_samples = 0;
    for (u8 s = 0; s < 8; s++) {
        for (volatile u32 d = 0; d < 4000; d++) {
        }
        if (gpio_read(CHOC_PIN_SW_A) == 0) {
            rescue_samples++;
        }
    }

    s_evt_head = 0;
    s_evt_tail = 0;

    if (rescue_samples == 8) {
        s_rescue_mode = 1;
        /* Blink "UP" on 7-seg and keep ONLY USB HID + BLE OTA active (no MIDI/ADC tasks) */
        chocolate_display_set_chars('U', 'P', 24);
        sys_hi_timer_add(NULL, chocolate_hw_scan_5ms, 5);
        return;
    }

    s_rescue_mode = 0;

    /* Configure Expression Pedal pin PC02 as analog input on AD_CH_PC2 */
    gpio_set_die(CHOC_PIN_EXP_PEDAL, 0);
    gpio_set_pull_up(CHOC_PIN_EXP_PEDAL, 0);
    gpio_set_pull_down(CHOC_PIN_EXP_PEDAL, 0);
    gpio_direction_input(CHOC_PIN_EXP_PEDAL);
    adc_add_sample_ch(AD_CH_PC2);

    /* Show "1A" on normal boot */
    s_bank = 1;
    s_active_sw = 0;
    chocolate_update_display(0);

    /* 5 ms hardware timer ISR (100 Hz/digit) + 20 ms app_core task timer */
    sys_hi_timer_add(NULL, chocolate_hw_scan_5ms, 5);
    sys_timer_add(NULL, chocolate_hw_task_20ms, 20);
}
