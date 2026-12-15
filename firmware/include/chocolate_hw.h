#ifndef CHOCOLATE_HW_H
#define CHOCOLATE_HW_H

#include "typedef.h"

/* Verified M-VAVE Chocolate / SINCO FootCtrl (AC636N / BR25) GPIO pinout */
#define CHOC_PIN_SW_A       IO_PORTB_03
#define CHOC_PIN_SW_B       IO_PORTB_02
#define CHOC_PIN_SW_C       IO_PORTA_02
#define CHOC_PIN_SW_D       IO_PORTA_03

#define CHOC_PIN_DIG0_EN    IO_PORTB_01   /* Right digit common (active HIGH) */
#define CHOC_PIN_DIG1_EN    IO_PORTB_07   /* Left digit common (active HIGH) */
#define CHOC_PIN_SR_CLK     IO_PORTB_05   /* Shift-register clock */
#define CHOC_PIN_SR_DATA    IO_PORTB_06   /* Shift-register data (active LOW) */

#define CHOC_PIN_STATUS_LED IO_PORTA_00   /* BLE / Status LED (active HIGH) */
#define CHOC_PIN_EXP_PEDAL  IO_PORTC_02   /* Expression pedal ADC (AD_CH_PC2) */

/* 7-segment bit masks (verified from FootCtrl_051 @ 0x01E16784 & 0x01E169F8) */
#define CHOC_SEG_D          0x01
#define CHOC_SEG_E          0x02
#define CHOC_SEG_C          0x04
#define CHOC_SEG_B          0x08
#define CHOC_SEG_G          0x10
#define CHOC_SEG_DP         0x20
#define CHOC_SEG_A          0x40
#define CHOC_SEG_F          0x80

typedef enum {
    CHOC_SW_EVT_RELEASE      = 0,
    CHOC_SW_EVT_PRESS        = 1,
    CHOC_SW_EVT_LONG_PRESS   = 2,
    CHOC_SW_EVT_LONG_RELEASE = 3,
    CHOC_SW_EVT_COMBO_AB     = 4,
    CHOC_SW_EVT_COMBO_CD     = 5,
} choc_sw_event_t;

void chocolate_hw_init(void);
u8   chocolate_hw_is_rescue_mode(void);
void chocolate_display_set_chars(char left, char right, u8 blink_period_ticks);
void chocolate_display_set_raw(u8 left_mask, u8 right_mask, u8 blink_period_ticks);
void chocolate_led_set_connected(u8 connected);

#endif /* CHOCOLATE_HW_H */
