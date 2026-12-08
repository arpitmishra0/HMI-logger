/*
  ESP32_Modbus_RTU_MQTT.ino  (HMI logger: Modbus RTU slave + Supabase sync; no MQTT any more)
  -------------------------------------------------------------------------
  ESP32-WROOM-32 port of the Nios II Modbus RTU slave (PFPLMPRO mdbus/hello_world.c)
  + Wi-Fi captive portal + HTTPS sync with Supabase (logging + remote read/write).

  WHAT IS KEPT FROM THE NIOS CODE (same register map, same behaviour)
    - Modbus RTU slave, ID 1, 19200 baud, 8N1, RS-485 half duplex (DE/RE pin).
    - Holding registers  0..223 (furparba[]), FC03 and FC04 both read this table.
    - Coils / inputs      0..255 (furparbba[] bit image), FC01 / FC02 read, FC05 / FC15 write.
    - FC06 / FC16 write holding registers.
    - Any other function code -> exception 01.
    - Every accepted frame: run assign_formulae(), answer the query.
    - Writing 22222 to register 223 (SAVE_COMMAND) saves registers 0..136 and the
      control/status bit image to flash (NVS here instead of EPCQ).
    - First boot (nothing saved yet): factory defaults from store_default_value_in_epcq().

  DELIBERATE FIXES vs the Nios code (they only change behaviour for bad requests)
    - Exception replies use (function | 0x80). The Nios code always sent 0x81.
    - Address / quantity limits are checked against the real table sizes, so a
      request can no longer read or write past the end of furparba[] / furparbba[].
    - Divisions in assign_formulae() are protected (ESP32 panics on divide-by-zero).
    - The save is done right after the reply to the "write 22222" frame
      (Nios did it on the following frame).

  STANDALONE (NO FPGA)
    Only the HMI is connected. The ESP32 itself is the register bank: whatever the HMI
    or the server writes stays in furparba[] / furparbba[] (no FPGA exchange).
    assign_formulae() still runs before every Modbus reply (set USE_NIOS_FORMULAE = false
    to switch it off). With it ON, these registers are CALCULATED and any value written
    to them directly is overwritten:
      MANUAL_DITA/DITB/DITB_1_CNT, SET_TOT_CNT, STRETCH_TOT_CNT, IDC/PIDC12_SET_REF_CNT_BTR/ETR,
      VMF_SET_REF_CNT, PRV_REF_CNT, SC_DCFB_MIN_REF_CNT, SC_DCUV_CNT, *_ACTUAL_VALUE,
      IDC12/DEL_IDC/IMF12/IMF/VMF/WD_TRIP_CNT, PH_CNT, DITA/DITB1_PH_SUB_CNT,
      ACTUAL_DITA/DITB/DITB1_VALUE, CL_START_TOT_VALUE, POS_NEG_WD_VALUE,
      MAX_FREQ_CNT, FREQ_ACTUAL_VALUE, OF_REF_CNT.
    (e.g. write IDC_MEAN_FB_CNT and IDC_ACTUAL_VALUE follows.)

  CLOUD: DIRECT TO SUPABASE (server reads AND writes, no broker)
    Every SYNC_PERIOD_MS the ESP32 makes one HTTPS POST to the Supabase Edge Function
    "device-sync" (supabase/functions/device-sync). That one call:
      - sends the live readings (stored in devices.last_live every time, and logged to
        table telemetry every LIVE_LOG_PERIOD_MS),
      - sends the full register dump every REGS_LOG_PERIOD_MS and soon after the HMI writes,
      - sends the answers (acks) to earlier server requests,
      - receives pending rows of table write_requests and executes them.
    After a server request arrives the ESP32 syncs every FAST_SYNC_MS for a while, so a
    working session feels quick; otherwise a new request waits up to SYNC_PERIOD_MS.

    Server requests (insert into write_requests (device, request) values (...)):
            {"reg":96,"value":2000}                  write one holding register
            {"reg":96,"values":[2000,1000,800]}      write consecutive registers (max 123)
            {"coil":77,"value":1}                    write one coil (1/0)
            {"coil":0,"values":[1,0,1,1]}            write consecutive coils (max 256)
            {"reg":120,"count":10}                   read registers  -> values in the ack
            {"coil":48,"count":16}                   read coils      -> values in the ack
            {"reg":223,"value":22222}                save to flash (same as from the HMI)
            {"cmd":"publish"|"restart"|"resetwifi"}  log registers now / reconnect Wi-Fi /
                                                     forget Wi-Fi and open the setup portal
    Remote writes go straight into the registers the HMI sees. Keep DEVICE_TOKEN secret.

  Board / libraries
    - ESP32 Arduino core 3.x (tested to compile with 3.3.8), board "ESP32 Dev Module".
    - No extra libraries (WiFi, HTTPClient, WebServer, DNSServer, Preferences are in the core).

  Wiring: TI ISO1450DW isolated half-duplex RS-485 transceiver (pins in USER CONFIG)
    ESP32 side (VCC1 = ESP32 3.3 V, GND1 = ESP32 GND):
      R   (receiver out)     -> GPIO16 (RX2)   + 10k pull-up to 3.3 V (the sketch also
                                                 enables the internal pull-up)
      D   (driver in)        -> GPIO17 (TX2)
      DE  + RE (tied)        -> GPIO4          HIGH = transmit, LOW = receive
    Bus side (VCC2 / GND2) is a separate isolated supply: the ISO1450 does not make its own,
    so feed VCC2 from an isolated DC-DC (e.g. 3.3 V or 5 V isolated module) referenced to GND2.
      A / B -> HMI A / B, GND2 -> HMI RS-485 ground/shield reference,
      120 ohm termination across A-B at each end of the cable.
    Decouple VCC1 and VCC2 with 0.1 uF + 1 uF close to the chip. Check pin numbers against
    the ISO1450 datasheet for the DW (SOIC-16 wide) package. If HMI shows no reply, swap A/B.

  SECURITY
    - Change AP_PASSWORD and DEVICE_TOKEN before deployment (token = long random string,
      registered in Supabase with register_device()).
    - CLOUD_TLS_INSECURE = true encrypts but does NOT verify Supabase's certificate.
      For production set it to false and paste the root CA of *.supabase.co into CLOUD_ROOT_CA
      (browser -> padlock -> certificate -> top of the chain -> export as Base-64 PEM).
*/

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <Preferences.h>
#include <HTTPClient.h>
#include "driver/gpio.h"

// =====================================================================
//                              USER CONFIG
// =====================================================================

// ---------------- Modbus RTU (same as Nios: slave 1, 19200 8N1) ----------------
#define MB_SERIAL Serial2
const uint8_t  MB_SLAVE_ID   = 1;
const uint32_t MB_BAUD       = 19200;      // Nios MB_BAUD_RATE 0xA2C @ 50 MHz = 19200
const int      MB_RX_PIN     = 16;
const int      MB_TX_PIN     = 17;
const int      MB_DE_PIN     = 4;          // ISO1450 DE+RE tied; -1 for auto-direction modules
const uint32_t MB_DE_SETUP_US = 20;        // driver enable time before first bit (ISO1450 needs < 1 us)
const uint32_t MB_PARTIAL_TIMEOUT_MS = 50;  // drop an incomplete frame after this idle time
const uint32_t PROCESS_REFRESH_MS = 500;    // re-run formulae when the HMI is silent
const bool     USE_NIOS_FORMULAE = true;    // false = pure register bank, nothing is recalculated

// ---------------- Supabase cloud sync ----------------
const char SYNC_URL[]     = "https://laqlvqncpqfhxghlqgnu.supabase.co/functions/v1/device-sync";
const char DEVICE_TOKEN[] = "CHANGE_ME_to_a_long_random_secret";  // same value in register_device()

const bool CLOUD_TLS_INSECURE = true;  // true = no certificate check (testing only)
const char CLOUD_ROOT_CA[] = R"PEM(
-----BEGIN CERTIFICATE-----
paste the root CA of supabase.co here and set CLOUD_TLS_INSECURE = false
-----END CERTIFICATE-----
)PEM";

// Free plan: 500k Edge Function calls / month. 8 s ~= 330k calls / month for one ESP32.
const unsigned long SYNC_PERIOD_MS      = 8000;    // normal check-in interval (= max write delay)
const unsigned long FAST_SYNC_MS        = 1000;    // interval while the server is sending requests
const unsigned long FAST_SYNC_WINDOW_MS = 60000;   // stay fast this long after the last request
const unsigned long LIVE_LOG_PERIOD_MS  = 30000;   // live row into table telemetry
const unsigned long REGS_LOG_PERIOD_MS  = 300000;  // full register dump into telemetry
const unsigned long HMI_CHANGE_MIN_MS   = 5000;    // min gap between "HMI wrote" dumps
const unsigned long SYNC_TIMEOUT_MS     = 8000;
const bool ALLOW_REMOTE_WRITE = true;              // false = server can only read

// ---------------- Captive portal ----------------
const char AP_SSID[]     = "ESP32-HMI-Setup";
const char AP_PASSWORD[] = "configure123"; // Change to a unique password (8+ chars)
const byte DNS_PORT = 53;

// =====================================================================
//              REGISTER MAP  (identical to hello_world.c #defines)
// =====================================================================

// Holding registers furparba[0..223]
enum : uint16_t {
  IDC_KP, IDC_KI, VMF_KP, VMF_KI, TOT_KP, TOT_KI, POWER_KP, POWER_KI, START_PI_CNT, TOT_ST_KP, TOT_ST_KI,
  PIDC12_SET_REF_CNT_BTR, PIDC12_SET_REF_CNT_ETR, POWER_GAIN, PRAMP_CNT, MIN_PI_CNT, START_PI_UL_CNT,
  SET_TOT_CNT, STRETCH_TOT_CNT, IDC_SET_REF_CNT_BTR, IDC_SET_REF_CNT_ETR, VMF_SET_REF_CNT, IMF12_TRIP_CNT,
  IDC12_TRIP_CNT, IMF_TRIP_CNT, SC_DCUV_CNT, SC_DCFB_MIN_REF_CNT, VMF_TRIP_CNT, MANUAL_DITA_CNT,
  MANUAL_DITB_CNT, MANUAL_DITB_1_CNT, IDCS_KP, IDCS_KI, PDLM_GAIN, TOT_REF_GAIN1, MCVT_KP, MCVT_KI,
  PRV_REF_CNT, CONV_PI_TS_CNT, ST_RG_TS_CNT, TOT_RG_TS_CNT, MCVT_PI_TS_CNT, IDCS_PI_TS_CNT, IDCS_EN_CNT,
  PIDC12_EXT_PI_GAIN, EL_TRIP_VALUEX100, IDC12_FFD_DLY_CNT, NUM_VMF_CYC, START_TOT_CNT, TOT_REF_GAIN2,
  MIN_PO_POT_REF, DEL_IDC_TRIP_CNT, TEST_INV_CNT, OF_REF_CNT, CONV1_PSR, CONV2_PSR, CONV3_PSR, CONV4_PSR,
  CONV5_PSR, CONV6_PSR, CONV7_PSR, CONV8_PSR, WD_TRIP_CNT, PO_POT_STEP_VALUE, MAINS_UV_REF_CNT, PH_CNT,
  MAX_FREQ_CNT, TOT_REF_GAIN3, COMM_FAIL_EN_CNT, MUL_PRV_CNT, MIN_PRV_FB_CNT, MIN_EL_FB_TRIP_CNT,
  DITA_PH_SUB_CNT, DITB1_PH_SUB_CNT, MAX_TOT_LIMIT_REF, CTDS_MIRC_DS, CTDS_MIRC_TEST12, CCR_CTDS_DS,
  CCR_CTDS_TEST12, EXTRAS_1, EXTRAS_2, EXTRAS_3, EXTRAS_4, EXTRAS_5, EXTRAS_6, EXTRAS_7, EXTRAS_8, EXTRAS_9,
  EXTRAS_10, EXTRAS_11, IDC_MAX, IDC12_MAX, VMF_MAX, IMF_MAX, IMF12_MAX, POWER_MAX, IDC_RF_VALUE_BTR,
  IDC_RF_VALUE_ETR, PIDC12_RF_VALUE_BTR, PIDC12_RF_VALUE_ETR, VMF_RF_VALUE, PRV_RF_VALUE, MANUAL_DITA_VALUE,
  MANUAL_DITB_VALUE, MANUAL_DITB_1_VALUE, SET_TOT_VALUE, STRETCH_TOT_VALUE, SC_DCUV_VALUE,
  SC_DCUV_MIN_RF_VALUE, OF_RF_VALUE, IDC12_TRIP_VALUE, IMF12_TRIP_VALUE, IMF_TRIP_VALUE, VMF_TRIP_VALUE,
  DEL_IDC_TRIP_VALUE, PH_VALUE, WD_TRIP_VALUE, DITA_PH_SUB_VALUE, DITB1_PH_SUB_VALUE, MAX_FREQ_VALUE,
  IDC_ACTUAL_VALUE, IDC1_ACTUAL_VALUE, IDC2_ACTUAL_VALUE, VMF_ACTUAL_VALUE, IMF_ACTUAL_VALUE,
  IMF1_ACTUAL_VALUE, IMF2_ACTUAL_VALUE, POWER_ACTUAL_VALUE, ACTUAL_TOT_VALUE, PRV_ACTUAL_VALUE,
  FREQ_ACTUAL_VALUE, ACTUAL_DITB_VALUE, ACTUAL_DITA_VALUE, ACTUAL_DITB1_VALUE, SC_DC_ACTUAL_VALUE,
  CL_START_TOT_VALUE, POS_NEG_WD_VALUE, ACTUAL_DITB_CNT, ACTUAL_DITA_CNT, ACTUAL_DITB1_CNT, SC_DCFB_CNT,
  HALF_OL_CNT, TOT_REF_CNT, CCI, MT_CNT, FREQUENCY_CNT, QUA_CYC_CNT, LTC, CAL_START_TOT_CNT, TOT_RF_CNT1,
  TOT_RF_CNT2, POS_NEG_WD_CNT, VMF_RMS_FB_CNT, IMF_RMS_FB_CNT, IMF1_RMS_FB_CNT, IMF2_RMS_FB_CNT,
  IDC_MEAN_FB_CNT, IDC1_MEAN_FB_CNT, IDC2_MEAN_FB_CNT, POWER_FB_CNT, EL_RMS_VALUEX100, MAINS_FB_CNT,
  PRV_FB_CNT, PFX1024_CNT, PP_CNT, PO_POT_VALUE, MANUAL_PO_POT_REF_CNT, PDLM_SET_RF_CNT, POWER_SET_RF_CNT,
  IDC12_50_100_TRIP_CNT, PIDC12_SET_RF_CNT, PIDC1_PIO_CNT, PIDC2_PIO_CNT, VMF_PIO_CNT, IDC_PIO_CNT,
  PO_PIO_CNT, IDCS_PIO_CNT, CCR_1, CCR_2, CCR, CCR_IDCS_1, CCR_IDCS_2, CCR_CONV1234, CCR_CONV5678, CCR_CONV1,
  CCR_CONV2, CCR_CONV3, CCR_CONV4, CCR_CONV5, CCR_CONV6, CCR_CONV7, CCR_CONV8, DEG_60_CNT_CONV1,
  CTDS_STATUS_CONV1, CTDS_STATUS_CONV2, CTDS_STATUS_CONV3, CTDS_STATUS_CONV4, CTDS_STATUS_CONV5,
  CTDS_STATUS_CONV6, CTDS_STATUS_CONV7, CTDS_STATUS_CONV8, EXTRAM10, EXTRAM9, EXTRAM8, EXTRAM7, EXTRAM6,
  EXTRAM5, EXTRAM4, EXTRAM3, EXTRAM2, EXTRAM1, STATUS_REGISTERA, STATUS_REGISTERB, STATUS_REGISTERC,
  STATUS_REGISTERD, STATUS_REGISTERE, STATUS_REGISTERF, STATUS_REGISTERG, STATUS_REGISTERH, STATUS_REGISTERI,
  CONTROL_REGISTERA, CONTROL_REGISTERB, CONTROL_REGISTERC, SAVE_COMMAND,
  REG_COUNT  // = 224
};

// Coil / discrete bit addresses (B_ prefix added only to avoid clashes with register names).
// Bits 0..47  = control registers A,B,C (furparbba[0..5])
// Bits 48..191 = status registers A..I (furparbba[6..23]); on the Nios these came from the FPGA
enum : uint16_t {
  B_CONV1, B_CONV2, B_CONV3, B_CONV4, B_CONV5, B_CONV6, B_CONV7, B_CONV8, B_TEST_RUN, B_FREQ_SEL,
  B_PSM_LFOR_EN_DIS, B_CTDS_EN_DIS, B_CTDS_RESET, B_STCOM_CTDS_CONV1, B_STCOM_CTDS_CONV2, B_STCOM_CTDS_CONV3,
  B_STCOM_CTDS_CONV4, B_STCOM_CTDS_CONV5, B_STCOM_CTDS_CONV6, B_STCOM_CTDS_CONV7, B_STCOM_CTDS_CONV8,
  B_AIP_EN_DIS, B_CONV_INV, B_COMM_FAIL_EN_DIS, B_ASC_EN_DIS, B_ITA_ITB_FF_EN_DIS, B_LOCAL_REMOTE,
  B_PDLM_EN_DIS, B_FO_ELM_EN_DIS, B_CONV_SWITCHING_EN_DIS, B_CDL_ON_OFF, B_PLC_STANDBY, B_IDCS_EN_DIS,
  B_EXS_15, B_EXS_14, B_EXS_13, B_EXS_12, B_EXS_11, B_EXS_10, B_EXS_9, B_EXS_8, B_EXS_7, B_EXS_6, B_EXS_5,
  B_EXS_4, B_EXS_3, B_EXS_2, B_EXS_1, B_CONVDOOR, B_INVDOOR, B_CWF_1, B_CWF_2, B_IWF, B_DWF_1, B_DWF_2,
  B_CPPF_1, B_CPPF_2, B_IPPF, B_SCPPF, B_CFB_1, B_CFB_2, B_PWT, B_WCH, B_MD_SHOOT, B_MAINS_ON, B_LEOFF,
  B_REOFF, B_READY_LAMP, B_READY, B_PLC_READY, B_PLC_PORD, B_HON_PB, B_HOFF_PB, B_RESET, B_CONV4_RD_EN_DIS,
  B_CONV34_RD_EN_DIS, B_CONV234_RD_EN_DIS, B_TRIP, B_VMF_TRIP, B_IMF_TRIP, B_IMF1_TRIP, B_IMF2_TRIP,
  B_IDC1_TRIP, B_IDC2_TRIP, B_EL_TRIP, B_LFOR_TRIP, B_LZF_RY_TRIP, B_LZF_YB_TRIP, B_LZF_BR_TRIP, B_RY_YB_PSF,
  B_RY_BR_PSF, B_AIP_FAIL, B_SC_DCUV_TRIP, B_SCSF_ISC, B_OF_TRIP, B_CFP_INV1_TRIP, B_CFP_INV2_TRIP,
  B_CFNP_INV1_TRIP, B_CFNP_INV2_TRIP, B_EL_FB_FAIL, B_ITA_FF, B_ITB_FF, B_OC, B_COMM_INV1_TRIP,
  B_COMM_INV2_TRIP, B_IDC1_FB_FAIL, B_IDC2_FB_FAIL, B_WD_TRIP, B_HEAT_ON_LTCH, B_HON_LAMP, B_RPFSC,
  B_INV1_PULSE_EN_DIS, B_INV2_PULSE_EN_DIS, B_INV_PULSE_EN_DIS, B_USOCH, B_PPG10, B_CCR_EN_DIS, B_PCD, B_RP,
  B_PIDC1_LIMIT_DISPLAY, B_PIDC2_LIMIT_DISPLAY, B_IDC_LIMIT_DISPLAY, B_VMF_LIMIT_DISPLAY,
  B_POWER_LIMIT_DISPLAY, B_LIMIT, B_PIDCL_DETECT, B_EXM_1, B_EXM_2, B_CONV1M, B_CONV2M, B_CONV3M, B_CONV4M,
  B_CONV5M, B_CONV6M, B_CONV7M, B_CONV8M, B_TEST_RUN_M, B_FREQ_SEL_M, B_PSM_LFOR_EN_DIS_M, B_CTDS_EN_DIS_M,
  B_CTDS_RESET_M, B_STCOM_CTDS_CONV1M, B_STCOM_CTDS_CONV2M, B_STCOM_CTDS_CONV3M, B_STCOM_CTDS_CONV4M,
  B_STCOM_CTDS_CONV5M, B_STCOM_CTDS_CONV6M, B_STCOM_CTDS_CONV7M, B_STCOM_CTDS_CONV8M, B_AIP_EN_DIS_M,
  B_CONV_INV_M, B_COMM_FAIL_EN_DIS_M, B_ASC_EN_DIS_M, B_ITA_ITB_FF_EN_DIS_M, B_LOCAL_REMOTE_M,
  B_PDLM_EN_DIS_M, B_FO_ELM_EN_DIS_M, B_CONV_SWITCHING_EN_DIS_M, B_CDL_ON_OFF_M, B_PLC_STANDBY_M,
  B_IDCS_EN_DIS_M, B_EXS_15M, B_EXS_14M, B_EXS_13M, B_EXS_12M, B_EXS_11M, B_EXS_10M, B_EXS_9M, B_EXS_8M,
  B_EXS_7M, B_EXS_6M, B_EXS_5M, B_EXS_4M, B_EXS_3M, B_EXS_2M, B_EXS_1M, B_STCOM_CTDS_LTCH_CONV1,
  B_STCOM_CTDS_LTCH_CONV2, B_STCOM_CTDS_LTCH_CONV3, B_STCOM_CTDS_LTCH_CONV4, B_STCOM_CTDS_LTCH_CONV5,
  B_STCOM_CTDS_LTCH_CONV6, B_STCOM_CTDS_LTCH_CONV7, B_STCOM_CTDS_LTCH_CONV8, B_EXM_3, B_EXM_4, B_EXM_5,
  B_EXM_6, B_EXM_7, B_EXM_8, B_EXM_9, B_EXM_10,
  BIT_DEFINED_COUNT  // = 192
};

const uint16_t BIT_BYTES       = 32;               // furparbba[32] -> 256 coil addresses
const uint16_t COIL_COUNT      = BIT_BYTES * 8;
const uint16_t SAVED_REG_COUNT = 137;              // Nios saved furparba[0..136]
const uint16_t SAVE_MAGIC      = 22222;            // write to SAVE_COMMAND to save

// =====================================================================
//                               DATA
// =====================================================================
uint16_t furparba[REG_COUNT];      // holding registers
uint8_t  furparbba[BIT_BYTES];     // coil / status bit image

SemaphoreHandle_t dataMutex = nullptr;   // guards furparba / furparbba
SemaphoreHandle_t saveMutex = nullptr;   // one flash save at a time (Modbus task or cloud request)
volatile bool hmiWroteFlag = false;     // set by Modbus task after FC05/06/15/16

struct ModbusStats {   // written only by the Modbus task, read by loop()
  uint32_t frames;        // valid frames for our ID
  uint32_t crcErrors;
  uint32_t exceptions;
  uint32_t otherSlave;
  uint32_t partialDropped;
  uint32_t saves;
  uint32_t lastFrameMs;
} mbStats = {};

// =====================================================================
//                       FORMULAE  (assign_formulae)
// =====================================================================
static inline uint16_t sdiv(uint32_t num, uint32_t den) {
  return den ? (uint16_t)(num / den) : 0;
}

void assignFormulae() {
  uint16_t *r = furparba;
  const uint32_t FREQ_VAR = 2000000UL;

  r[MANUAL_DITA_CNT]        = (uint16_t)(r[MANUAL_DITA_VALUE] * 10UL);
  r[MANUAL_DITB_CNT]        = (uint16_t)(r[MANUAL_DITB_VALUE] * 20UL);
  r[MANUAL_DITB_1_CNT]      = (uint16_t)(r[MANUAL_DITB_1_VALUE] * 5UL);
  r[SET_TOT_CNT]            = (uint16_t)(r[SET_TOT_VALUE] * 20UL);
  r[STRETCH_TOT_CNT]        = (uint16_t)(r[STRETCH_TOT_VALUE] * 20UL);
  r[IDC_SET_REF_CNT_BTR]    = sdiv(r[IDC_RF_VALUE_BTR] * 32768UL, r[IDC_MAX]);
  r[IDC_SET_REF_CNT_ETR]    = sdiv(r[IDC_RF_VALUE_ETR] * 32768UL, r[IDC_MAX]);
  r[PIDC12_SET_REF_CNT_BTR] = sdiv(r[PIDC12_RF_VALUE_BTR] * 32768UL, r[IDC12_MAX]);
  r[PIDC12_SET_REF_CNT_ETR] = sdiv(r[PIDC12_RF_VALUE_ETR] * 32768UL, r[IDC12_MAX]);
  r[VMF_SET_REF_CNT]        = sdiv(r[VMF_RF_VALUE] * 23239UL, r[VMF_MAX]);
  r[PRV_REF_CNT]            = sdiv(r[PRV_RF_VALUE] * 23239UL, r[VMF_MAX]);
  r[SC_DCFB_MIN_REF_CNT]    = sdiv(r[SC_DCUV_MIN_RF_VALUE] * 5000UL, 2000);
  r[SC_DCUV_CNT]            = sdiv(r[SC_DCUV_VALUE] * 5000UL, 2000);
  r[IDC_ACTUAL_VALUE]       = sdiv(r[IDC_MEAN_FB_CNT] * (uint32_t)r[IDC_MAX], 32768);
  r[IDC1_ACTUAL_VALUE]      = sdiv(r[IDC1_MEAN_FB_CNT] * (uint32_t)r[IDC12_MAX], 32768);
  r[IDC2_ACTUAL_VALUE]      = sdiv(r[IDC2_MEAN_FB_CNT] * (uint32_t)r[IDC12_MAX], 32768);
  r[VMF_ACTUAL_VALUE]       = sdiv(r[VMF_RMS_FB_CNT] * (uint32_t)r[VMF_MAX], 23239);
  r[PRV_ACTUAL_VALUE]       = sdiv(r[PRV_FB_CNT] * (uint32_t)r[VMF_MAX], 23239);
  r[IMF_ACTUAL_VALUE]       = sdiv(r[IMF_RMS_FB_CNT] * (uint32_t)r[IMF_MAX], 32768);
  r[IMF1_ACTUAL_VALUE]      = sdiv(r[IMF1_RMS_FB_CNT] * (uint32_t)r[IMF12_MAX], 32768);
  r[IMF2_ACTUAL_VALUE]      = sdiv(r[IMF2_RMS_FB_CNT] * (uint32_t)r[IMF12_MAX], 32768);
  r[POWER_ACTUAL_VALUE]     = sdiv(r[POWER_FB_CNT] * (uint32_t)r[POWER_MAX], 32768);
  r[SC_DC_ACTUAL_VALUE]     = sdiv(r[SC_DCFB_CNT] * 2000UL, 5000);
  r[ACTUAL_TOT_VALUE]       = r[MT_CNT] / 20;
  r[IDC12_TRIP_CNT]         = sdiv(r[IDC12_TRIP_VALUE] * 32768UL, r[IDC12_MAX]);
  r[DEL_IDC_TRIP_CNT]       = sdiv(r[DEL_IDC_TRIP_VALUE] * 32768UL, r[IDC12_MAX]);
  r[IMF12_TRIP_CNT]         = sdiv(r[IMF12_TRIP_VALUE] * 32768UL, r[IMF12_MAX]);
  r[IMF_TRIP_CNT]           = sdiv(r[IMF_TRIP_VALUE] * 32768UL, r[IMF_MAX]);
  r[VMF_TRIP_CNT]           = sdiv(r[VMF_TRIP_VALUE] * 23239UL, r[VMF_MAX]);
  r[WD_TRIP_CNT]            = (uint16_t)(r[WD_TRIP_VALUE] * 20UL);
  r[PH_CNT]                 = (uint16_t)(r[PH_VALUE] * 20UL);
  r[DITA_PH_SUB_CNT]        = (uint16_t)(r[DITA_PH_SUB_VALUE] * 10UL);
  r[DITB1_PH_SUB_CNT]       = (uint16_t)(r[DITB1_PH_SUB_VALUE] * 5UL);
  r[ACTUAL_DITB_VALUE]      = r[ACTUAL_DITB_CNT] / 20;
  r[ACTUAL_DITA_VALUE]      = r[ACTUAL_DITA_CNT] / 10;
  r[ACTUAL_DITB1_VALUE]     = r[ACTUAL_DITB1_CNT] / 5;
  r[CL_START_TOT_VALUE]     = r[CAL_START_TOT_CNT] / 20;
  r[POS_NEG_WD_VALUE]       = r[POS_NEG_WD_CNT] / 20;

  r[MAX_FREQ_CNT]      = (uint16_t)(sdiv(FREQ_VAR, r[MAX_FREQ_VALUE] * 2UL) * 5UL);
  r[FREQ_ACTUAL_VALUE] = sdiv(FREQ_VAR, r[FREQUENCY_CNT]) / 2;
  r[OF_REF_CNT]        = sdiv(FREQ_VAR, r[OF_RF_VALUE]) / 2;
}

void runFormulae() {
  if (USE_NIOS_FORMULAE) assignFormulae();
}

// =====================================================================
//              PARAMETER STORAGE  (EPCQ last block -> ESP32 NVS)
// =====================================================================
struct ParamImage {
  uint8_t  magic;                    // 0x55, same marker as flashbuff[511]
  uint8_t  version;
  uint16_t regs[SAVED_REG_COUNT];    // furparba[0..136]
  uint8_t  bits[BIT_BYTES];          // furparbba[]
};
const uint8_t PARAM_MAGIC = 0x55;
const uint8_t PARAM_VERSION = 1;
Preferences paramStore;
ParamImage paramImg;   // global: Arduino auto-prototypes cannot see struct types in signatures

void takeParamImage() {
  ParamImage &img = paramImg;
  img.magic = PARAM_MAGIC;
  img.version = PARAM_VERSION;
  memcpy(img.regs, furparba, sizeof(img.regs));
  memcpy(img.bits, furparbba, sizeof(img.bits));
}

bool writeParamImage() {
  const ParamImage &img = paramImg;
  paramStore.begin("mbparams", false);
  size_t n = paramStore.putBytes("img", &img, sizeof(img));
  paramStore.end();
  return n == sizeof(img);
}

// store_default_value_in_epcq() values
void loadFactoryDefaults() {
  memset(furparba, 0, sizeof(furparba));
  memset(furparbba, 0, sizeof(furparbba));
  uint16_t *r = furparba;
  r[IDC_KP] = 1400;  r[IDC_KI] = 800;  r[VMF_KP] = 800;  r[VMF_KI] = 400;
  r[TOT_KP] = 1;     r[TOT_KI] = 8500; r[POWER_KP] = 500; r[POWER_KI] = 300;
  r[START_PI_CNT] = 19000; r[TOT_ST_KP] = 1; r[TOT_ST_KI] = 13500;
  r[POWER_GAIN] = 100; r[PRAMP_CNT] = 25; r[MIN_PI_CNT] = 17000; r[START_PI_UL_CNT] = 25000;
  r[IDCS_KP] = 1000; r[IDCS_KI] = 400; r[PDLM_GAIN] = 511; r[TOT_REF_GAIN1] = 100;
  r[MCVT_KP] = 200;  r[MCVT_KI] = 100;
  r[CONV_PI_TS_CNT] = 16; r[ST_RG_TS_CNT] = 8; r[TOT_RG_TS_CNT] = 16;
  r[MCVT_PI_TS_CNT] = 32; r[IDCS_PI_TS_CNT] = 32;
  r[PIDC12_EXT_PI_GAIN] = 15; r[EL_TRIP_VALUEX100] = 250; r[IDC12_FFD_DLY_CNT] = 100;
  r[NUM_VMF_CYC] = 2; r[START_TOT_CNT] = 16000; r[TOT_REF_GAIN2] = 16000;
  r[MIN_PO_POT_REF] = 5; r[IDCS_EN_CNT] = 5000; r[TEST_INV_CNT] = 20000;
  r[CONV1_PSR] = 0; r[CONV2_PSR] = 1; r[CONV3_PSR] = 2;  r[CONV4_PSR] = 3;
  r[CONV5_PSR] = 7; r[CONV6_PSR] = 8; r[CONV7_PSR] = 9;  r[CONV8_PSR] = 10;
  r[PO_POT_STEP_VALUE] = 1; r[MAINS_UV_REF_CNT] = 8000; r[TOT_REF_GAIN3] = 12000;
  r[COMM_FAIL_EN_CNT] = 5000; r[MUL_PRV_CNT] = 90; r[MIN_PRV_FB_CNT] = 327;
  r[MIN_EL_FB_TRIP_CNT] = 1000; r[MAX_TOT_LIMIT_REF] = 8000;
  r[CTDS_MIRC_DS] = 3200; r[CTDS_MIRC_TEST12] = 2000; r[CCR_CTDS_DS] = 2080; r[CCR_CTDS_TEST12] = 4166;
  r[EXTRAS_1] = 1001; r[EXTRAS_2] = 1002; r[EXTRAS_3] = 1003; r[EXTRAS_4] = 1004;
  r[EXTRAS_5] = 1005; r[EXTRAS_6] = 1006; r[EXTRAS_7] = 1007; r[EXTRAS_8] = 1008;
  r[EXTRAS_9] = 1009; r[EXTRAS_10] = 2000; r[EXTRAS_11] = 200;
  r[IDC_MAX] = 16000; r[IDC12_MAX] = 8000; r[VMF_MAX] = 7150; r[IMF_MAX] = 7500;
  r[IMF12_MAX] = 5000; r[POWER_MAX] = 28000;
  r[IDC_RF_VALUE_BTR] = 2000; r[IDC_RF_VALUE_ETR] = 1000;
  r[PIDC12_RF_VALUE_BTR] = 800; r[PIDC12_RF_VALUE_ETR] = 1200;
  r[VMF_RF_VALUE] = 2000; r[PRV_RF_VALUE] = 300;
  r[MANUAL_DITA_VALUE] = 2500; r[MANUAL_DITB_VALUE] = 400; r[MANUAL_DITB_1_VALUE] = 5000;
  r[SET_TOT_VALUE] = 180; r[STRETCH_TOT_VALUE] = 360;
  r[SC_DCUV_VALUE] = 750; r[SC_DCUV_MIN_RF_VALUE] = 1350; r[OF_RF_VALUE] = 350;
  r[IDC12_TRIP_VALUE] = 2500; r[IMF12_TRIP_VALUE] = 1500; r[IMF_TRIP_VALUE] = 3500;
  r[VMF_TRIP_VALUE] = 2250; r[DEL_IDC_TRIP_VALUE] = 4000; r[PH_VALUE] = 400;
  r[WD_TRIP_VALUE] = 2000; r[DITA_PH_SUB_VALUE] = 200; r[DITB1_PH_SUB_VALUE] = 400;
  r[MAX_FREQ_VALUE] = 205;
  r[SAVE_COMMAND] = 0;
}

// firsttime_access_eeprom() + restore_default_value_from_epcq()
void restoreParams() {
  ParamImage &img = paramImg;
  bool ok = false;
  paramStore.begin("mbparams", true);
  if (paramStore.getBytesLength("img") == sizeof(img)) {
    paramStore.getBytes("img", &img, sizeof(img));
    ok = (img.magic == PARAM_MAGIC && img.version == PARAM_VERSION);
  }
  paramStore.end();

  if (!ok) {
    Serial.println("No saved parameters: writing factory defaults to flash.");
    loadFactoryDefaults();
    takeParamImage();
    writeParamImage();
    return;
  }
  memset(furparba, 0, sizeof(furparba));
  memcpy(furparba, img.regs, sizeof(img.regs));
  memcpy(furparbba, img.bits, sizeof(img.bits));
  Serial.println("Parameters restored from flash.");
}

// Call with dataMutex held. True (and clears it) if 22222 was written to SAVE_COMMAND.
bool consumeSaveRequest() {
  if (furparba[SAVE_COMMAND] != SAVE_MAGIC) return false;
  furparba[SAVE_COMMAND] = 0;
  return true;
}

// Call WITHOUT dataMutex held. Snapshot + NVS write.
bool saveParamsNow() {
  xSemaphoreTake(saveMutex, portMAX_DELAY);
  xSemaphoreTake(dataMutex, portMAX_DELAY);
  takeParamImage();
  xSemaphoreGive(dataMutex);
  bool ok = writeParamImage();
  if (ok) mbStats.saves++;
  xSemaphoreGive(saveMutex);
  Serial.println(ok ? "Parameters saved to flash." : "ERROR: parameter save failed.");
  return ok;
}

// =====================================================================
//                          MODBUS RTU SLAVE
// =====================================================================
const size_t MB_BUF_SIZE = 300;   // same as modbus_data[300]

uint16_t mbCrc16(const uint8_t *data, size_t len) {
  uint16_t crc = 0xFFFF;
  for (size_t i = 0; i < len; i++) {
    crc ^= data[i];
    for (uint8_t b = 0; b < 8; b++) crc = (crc & 1) ? (crc >> 1) ^ 0xA001 : (crc >> 1);
  }
  return crc;
}

static inline uint16_t be16(const uint8_t *p) { return ((uint16_t)p[0] << 8) | p[1]; }

static inline bool getBit(uint16_t addr) { return (furparbba[addr >> 3] >> (addr & 7)) & 1; }
static inline void setBit(uint16_t addr, bool on) {
  if (on) furparbba[addr >> 3] |= (1 << (addr & 7));
  else    furparbba[addr >> 3] &= ~(1 << (addr & 7));
}

bool mbKnownFc(uint8_t fc) {
  return fc == 0x01 || fc == 0x02 || fc == 0x03 || fc == 0x04 ||
         fc == 0x05 || fc == 0x06 || fc == 0x0F || fc == 0x10;
}

// Expected request length incl. CRC (next_receive_data_count()). 0 = not known yet.
size_t mbExpectedLength(const uint8_t *f, size_t len) {
  if (len < 2) return 0;
  switch (f[1]) {
    case 0x01: case 0x02: case 0x03: case 0x04: case 0x05: case 0x06:
      return 8;
    case 0x0F: case 0x10:
      return (len < 7) ? 0 : (size_t)9 + f[6];
    default:
      return 0;
  }
}

size_t mbException(const uint8_t *req, uint8_t code, uint8_t *tx) {
  tx[0] = req[0];
  tx[1] = req[1] | 0x80;
  tx[2] = code;
  mbStats.exceptions++;
  return 3;
}

// FC01 / FC02: read coils / discrete inputs from furparbba[]
size_t mbReadBits(const uint8_t *req, uint8_t *tx) {
  uint16_t start = be16(req + 2), qty = be16(req + 4);
  if (qty < 1 || qty > 2000) return mbException(req, 0x03, tx);
  if ((uint32_t)start + qty > COIL_COUNT) return mbException(req, 0x02, tx);
  uint8_t byteCount = (qty + 7) / 8;
  tx[0] = req[0]; tx[1] = req[1]; tx[2] = byteCount;
  memset(tx + 3, 0, byteCount);
  for (uint16_t i = 0; i < qty; i++)
    if (getBit(start + i)) tx[3 + (i >> 3)] |= (1 << (i & 7));
  return 3 + byteCount;
}

// FC03 / FC04: read furparba[]
size_t mbReadRegs(const uint8_t *req, uint8_t *tx) {
  uint16_t start = be16(req + 2), qty = be16(req + 4);
  if (qty < 1 || qty > 125) return mbException(req, 0x03, tx);
  if ((uint32_t)start + qty > REG_COUNT) return mbException(req, 0x02, tx);
  tx[0] = req[0]; tx[1] = req[1]; tx[2] = qty * 2;
  for (uint16_t i = 0; i < qty; i++) {
    tx[3 + 2 * i]     = furparba[start + i] >> 8;
    tx[3 + 2 * i + 1] = furparba[start + i] & 0xFF;
  }
  return 3 + qty * 2;
}

// FC05: write single coil
size_t mbWriteCoil(const uint8_t *req, uint8_t *tx) {
  uint16_t addr = be16(req + 2), value = be16(req + 4);
  if (value != 0xFF00 && value != 0x0000) return mbException(req, 0x03, tx);
  if (addr >= COIL_COUNT) return mbException(req, 0x02, tx);
  setBit(addr, value == 0xFF00);
  memcpy(tx, req, 6);
  return 6;
}

// FC06: write single register
size_t mbWriteReg(const uint8_t *req, uint8_t *tx) {
  uint16_t addr = be16(req + 2);
  if (addr >= REG_COUNT) return mbException(req, 0x02, tx);
  furparba[addr] = be16(req + 4);
  memcpy(tx, req, 6);
  return 6;
}

// FC15: write multiple coils
size_t mbWriteCoils(const uint8_t *req, size_t len, uint8_t *tx) {
  uint16_t start = be16(req + 2), qty = be16(req + 4);
  uint8_t byteCount = req[6];
  if (qty < 1 || qty > 1968 || byteCount != (qty + 7) / 8 || len != (size_t)7 + byteCount)
    return mbException(req, 0x03, tx);
  if ((uint32_t)start + qty > COIL_COUNT) return mbException(req, 0x02, tx);
  for (uint16_t i = 0; i < qty; i++)
    setBit(start + i, (req[7 + (i >> 3)] >> (i & 7)) & 1);
  memcpy(tx, req, 6);
  return 6;
}

// FC16: write multiple registers
size_t mbWriteRegs(const uint8_t *req, size_t len, uint8_t *tx) {
  uint16_t start = be16(req + 2), qty = be16(req + 4);
  uint8_t byteCount = req[6];
  if (qty < 1 || qty > 123 || byteCount != qty * 2 || len != (size_t)7 + byteCount)
    return mbException(req, 0x03, tx);
  if ((uint32_t)start + qty > REG_COUNT) return mbException(req, 0x02, tx);
  for (uint16_t i = 0; i < qty; i++) furparba[start + i] = be16(req + 7 + 2 * i);
  memcpy(tx, req, 6);
  return 6;
}

// send_response_to_query()
size_t mbHandleRequest(const uint8_t *req, size_t len, uint8_t *tx) {
  switch (req[1]) {
    case 0x01: case 0x02: return mbReadBits(req, tx);
    case 0x03: case 0x04: return mbReadRegs(req, tx);
    case 0x05: return mbWriteCoil(req, tx);
    case 0x06: return mbWriteReg(req, tx);
    case 0x0F: return mbWriteCoils(req, len, tx);
    case 0x10: return mbWriteRegs(req, len, tx);
    default:   return mbException(req, 0x01, tx);
  }
}

void mbSend(uint8_t *frame, size_t len) {
  uint16_t crc = mbCrc16(frame, len);
  frame[len++] = crc & 0xFF;          // CRC low byte first
  frame[len++] = crc >> 8;
  if (MB_DE_PIN >= 0) {
    digitalWrite(MB_DE_PIN, HIGH);
    delayMicroseconds(MB_DE_SETUP_US);
  }
  MB_SERIAL.write(frame, len);
  MB_SERIAL.flush();                   // wait until the last stop bit has left
  if (MB_DE_PIN >= 0) {
    digitalWrite(MB_DE_PIN, LOW);      // back to receive
    // While RE is high the ISO1450 receiver output is off; drop any glitch byte picked up
    // around the DE/RE switch-over so it cannot corrupt the next request.
    delayMicroseconds(50);
    while (MB_SERIAL.available() > 0) MB_SERIAL.read();
  }
}

// One complete frame: CRC check, ID check, process exchange, formulae, reply, save.
void mbProcessFrame(const uint8_t *rx, size_t len, uint8_t *tx) {
  if (len < 4) return;
  uint16_t crcRx = (uint16_t)rx[len - 2] | ((uint16_t)rx[len - 1] << 8);
  if (mbCrc16(rx, len - 2) != crcRx) { mbStats.crcErrors++; return; }
  if (rx[0] != MB_SLAVE_ID) { mbStats.otherSlave++; return; }   // broadcast/other IDs ignored (as Nios)

  bool saveNow;
  size_t txLen;

  xSemaphoreTake(dataMutex, portMAX_DELAY);
  runFormulae();
  txLen = mbHandleRequest(rx, len - 2, tx);
  saveNow = consumeSaveRequest();
  xSemaphoreGive(dataMutex);

  mbSend(tx, txLen);
  mbStats.frames++;
  mbStats.lastFrameMs = millis();

  uint8_t fc = rx[1];
  if (!(tx[1] & 0x80) && (fc == 0x05 || fc == 0x06 || fc == 0x0F || fc == 0x10))
    hmiWroteFlag = true;                       // tell loop() to publish the new values
  if (saveNow) saveParamsNow();
}

void modbusTask(void *) {
  static uint8_t rx[MB_BUF_SIZE];
  static uint8_t tx[MB_BUF_SIZE];
  size_t rxLen = 0;
  uint32_t lastByteUs = micros();
  uint32_t lastRefreshMs = millis();
  const uint32_t charUs = (11UL * 1000000UL) / MB_BAUD + 1;          // 1 char = 11 bits
  const uint32_t gapUs  = max<uint32_t>(1750UL, (charUs * 35UL) / 10); // t3.5

  for (;;) {
    bool got = false;
    while (MB_SERIAL.available() > 0) {
      int c = MB_SERIAL.read();
      if (c < 0) break;
      if (rxLen < MB_BUF_SIZE) rx[rxLen++] = (uint8_t)c;
      lastByteUs = micros();
      got = true;
    }

    if (rxLen > 0) {
      size_t need = mbExpectedLength(rx, rxLen);
      uint32_t idleUs = micros() - lastByteUs;

      if (need > MB_BUF_SIZE) {                                   // impossible length -> resync
        mbStats.partialDropped++;
        rxLen = 0;
      } else if (need && rxLen >= need) {                         // complete known frame
        mbProcessFrame(rx, need, tx);
        lastRefreshMs = millis();
        rxLen = 0;                                                // trailing noise dropped
      } else if (rxLen >= 2 && !mbKnownFc(rx[1]) && idleUs >= gapUs) {
        mbProcessFrame(rx, rxLen, tx);                            // unknown FC -> exception 01
        rxLen = 0;
      } else if (idleUs >= MB_PARTIAL_TIMEOUT_MS * 1000UL) {      // incomplete frame
        mbStats.partialDropped++;
        rxLen = 0;
      }
    }
    // Extra vs Nios: keep calculated values fresh for the cloud even when no HMI is polling.
    if (rxLen == 0 && millis() - lastRefreshMs >= PROCESS_REFRESH_MS) {
      lastRefreshMs = millis();
      xSemaphoreTake(dataMutex, portMAX_DELAY);
      runFormulae();
      xSemaphoreGive(dataMutex);
    }

    if (!got) vTaskDelay(1);
  }
}

void startModbus() {
  if (MB_DE_PIN >= 0) {
    pinMode(MB_DE_PIN, OUTPUT);
    digitalWrite(MB_DE_PIN, LOW);      // receive
  }
  MB_SERIAL.setRxBufferSize(512);
  MB_SERIAL.begin(MB_BAUD, SERIAL_8N1, MB_RX_PIN, MB_TX_PIN);
  MB_SERIAL.setRxFIFOFull(1);          // hand every byte to the driver immediately
  // Keep RX at idle-high while the ISO1450 receiver is disabled (DE/RE high) or unpowered.
  gpio_pullup_en((gpio_num_t)MB_RX_PIN);

  xSemaphoreTake(dataMutex, portMAX_DELAY);
  runFormulae();
  xSemaphoreGive(dataMutex);

  // Core 1, higher priority than loop(): Wi-Fi/TLS work never blocks the HMI link.
  xTaskCreatePinnedToCore(modbusTask, "modbus", 6144, nullptr, 5, nullptr, 1);
  Serial.printf("Modbus RTU slave %u started: %lu baud 8N1, RX=%d TX=%d DE=%d\n",
                MB_SLAVE_ID, (unsigned long)MB_BAUD, MB_RX_PIN, MB_TX_PIN, MB_DE_PIN);
}

// =====================================================================
//                 Wi-Fi / CAPTIVE PORTAL / STATUS PAGE
// =====================================================================
WebServer server(80);
DNSServer dnsServer;
Preferences wifiPrefs;
WiFiClientSecure cloudClient;
HTTPClient http;

String savedSsid, savedPassword;
String deviceId;
bool portalActive = false;
bool webServerStarted = false;
bool restartRequested = false;
bool forceRegsLog = true;          // first sync sends a register dump
bool bootEventPending = true;
unsigned long restartAtMs = 0;
unsigned long lastSyncMs = 0, lastLiveLogMs = 0, lastRegsLogMs = 0, fastSyncUntilMs = 0;
unsigned long lastWiFiAttemptMs = 0, lastSyncOkMs = 0, syncSeq = 0;
int lastSyncHttpCode = 0;

void startStatusServer();
void requestWiFiReset();

String htmlHeader(const String &title) {
  String page;
  page.reserve(2400);
  page += F("<!doctype html><html><head><meta charset='utf-8'>");
  page += F("<meta name='viewport' content='width=device-width,initial-scale=1'>");
  page += F("<title>"); page += title; page += F("</title><style>");
  page += F("body{font-family:Arial,sans-serif;max-width:620px;margin:24px auto;padding:0 14px;background:#f3f5f7;color:#17202a}");
  page += F(".card{background:#fff;padding:20px;border-radius:12px;box-shadow:0 2px 12px #0001;margin-bottom:14px}");
  page += F("label{display:block;font-weight:bold;margin-top:14px}input{box-sizing:border-box;width:100%;padding:12px;margin-top:6px;border:1px solid #bbc3cc;border-radius:7px;font-size:16px}");
  page += F("button,.button{display:inline-block;box-sizing:border-box;width:100%;padding:12px;margin-top:16px;background:#1769d2;color:white;border:0;border-radius:7px;font-size:16px;text-align:center;text-decoration:none}");
  page += F(".danger{background:#b42318}.muted{color:#596579;font-size:13px}.value{font-weight:bold;overflow-wrap:anywhere}</style></head><body>");
  return page;
}

void addRow(String &page, const __FlashStringHelper *label, const String &value) {
  page += F("<p>"); page += label; page += F(": <span class='value'>"); page += value; page += F("</span></p>");
}

void handleRoot() {
  String page = htmlHeader(portalActive ? "ESP32 Wi-Fi Setup" : "ESP32 Modbus Gateway");
  page += F("<div class='card'><h2>");
  page += portalActive ? F("ESP32 Wi-Fi Setup") : F("ESP32 Modbus Gateway");
  page += F("</h2>");

  if (portalActive) {
    page += F("<p>Enter the Wi-Fi details for the network this ESP32 should join.</p>");
    page += F("<form method='POST' action='/save'>");
    page += F("<label for='ssid'>Wi-Fi name (SSID)</label><input id='ssid' name='ssid' maxlength='32' required autocomplete='off'>");
    page += F("<label for='password'>Wi-Fi password</label><input id='password' name='password' type='password' maxlength='63' autocomplete='new-password'>");
    page += F("<button type='submit'>Save &amp; Connect</button></form>");
    page += F("<p class='muted'>Modbus RTU keeps running while this page is open. If the page does not open automatically, browse to http://192.168.4.1.</p>");
  } else {
    unsigned long lastAge = mbStats.lastFrameMs ? (millis() - mbStats.lastFrameMs) / 1000 : 0;
    addRow(page, F("Device ID"), deviceId);
    addRow(page, F("Wi-Fi"), WiFi.status() == WL_CONNECTED ? String("Connected (") + WiFi.SSID() + ")" : String("Disconnected"));
    addRow(page, F("IP address"), WiFi.localIP().toString());
    addRow(page, F("Cloud sync"), lastSyncOkMs ? String((millis() - lastSyncOkMs) / 1000) + " s ago" : String("not yet"));
    addRow(page, F("Last sync HTTP code"), String(lastSyncHttpCode));
    addRow(page, F("Modbus frames OK"), String(mbStats.frames));
    addRow(page, F("Modbus CRC errors"), String(mbStats.crcErrors));
    addRow(page, F("Modbus exceptions"), String(mbStats.exceptions));
    addRow(page, F("Last HMI frame"), mbStats.lastFrameMs ? String(lastAge) + " s ago" : String("none yet"));
    addRow(page, F("Parameter saves"), String(mbStats.saves));
    addRow(page, F("Uptime"), String(millis() / 1000) + " s");
    page += F("<a class='button' href='/status'>Refresh status</a>");
    page += F("<form method='POST' action='/resetwifi' onsubmit=\"return confirm('Erase saved Wi-Fi and restart setup?')\">");
    page += F("<button class='danger' type='submit'>Reset Wi-Fi / Reconfigure</button></form>");
  }
  page += F("</div></body></html>");
  server.send(200, "text/html; charset=utf-8", page);
}

void handleStatus() {
  if (portalActive) {
    server.sendHeader("Location", "/", true);
    server.send(302, "text/plain", "");
    return;
  }
  handleRoot();
}

void handleSave() {
  String ssid = server.arg("ssid");
  String password = server.arg("password");
  ssid.trim();

  if (ssid.isEmpty() || ssid.length() > 32 || password.length() > 63) {
    server.send(400, "text/html; charset=utf-8", htmlHeader("Invalid Wi-Fi details") +
      String("<div class='card'><h2>Invalid Wi-Fi details</h2><p>Check the SSID and password lengths.</p><a href='/'>Go back</a></div></body></html>"));
    return;
  }

  wifiPrefs.begin("wifi-config", false);
  wifiPrefs.putString("ssid", ssid);
  wifiPrefs.putString("password", password);
  wifiPrefs.end();
  savedSsid = ssid;
  savedPassword = password;

  server.send(200, "text/html; charset=utf-8",
    "<!doctype html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'></head>"
    "<body style='font-family:Arial;padding:24px'><h2>Wi-Fi details saved</h2>"
    "<p>The ESP32 will now connect to your router. Wait 20-30 seconds, then check the status page or Serial Monitor.</p></body></html>");
  restartRequested = true;
  restartAtMs = millis() + 1200;
}

void handleResetWiFi() {
  server.send(200, "text/html; charset=utf-8",
    "<!doctype html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'></head>"
    "<body style='font-family:Arial;padding:24px'><h2>Wi-Fi settings reset</h2>"
    "<p>The ESP32 will open the ESP32-HMI-Setup network.</p></body></html>");
  requestWiFiReset();
}

void handleCaptiveRedirect() {
  server.sendHeader("Location", String("http://") + WiFi.softAPIP().toString() + "/", true);
  server.send(302, "text/plain", "");
}

void configureWebRoutes() {
  server.on("/", HTTP_GET, handleRoot);
  server.on("/status", HTTP_GET, handleStatus);
  server.on("/save", HTTP_POST, handleSave);
  server.on("/resetwifi", HTTP_POST, handleResetWiFi);
  server.on("/generate_204", HTTP_GET, handleCaptiveRedirect);
  server.on("/gen_204", HTTP_GET, handleCaptiveRedirect);
  server.on("/hotspot-detect.html", HTTP_GET, handleRoot);
  server.on("/library/test/success.html", HTTP_GET, handleRoot);
  server.on("/connecttest.txt", HTTP_GET, handleRoot);
  server.on("/ncsi.txt", HTTP_GET, handleRoot);
  server.on("/fwlink", HTTP_GET, handleCaptiveRedirect);
  server.onNotFound([]() {
    if (portalActive) handleCaptiveRedirect();
    else server.send(404, "text/plain", "Not found. Open / for device status.");
  });
}

void startWebServer() {
  if (!webServerStarted) {
    server.begin();
    webServerStarted = true;
  }
}

void stopWebServer() {
  if (webServerStarted) {
    server.stop();
    webServerStarted = false;
  }
}

void startPortal() {
  portalActive = true;
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAPConfig(IPAddress(192, 168, 4, 1), IPAddress(192, 168, 4, 1), IPAddress(255, 255, 255, 0));
  bool ok = WiFi.softAP(AP_SSID, AP_PASSWORD);
  Serial.print("Setup AP: "); Serial.println(ok ? "started" : "FAILED");
  Serial.print("SSID: "); Serial.println(AP_SSID);
  Serial.print("Open: http://"); Serial.println(WiFi.softAPIP());
  dnsServer.start(DNS_PORT, "*", WiFi.softAPIP());
  startWebServer();
}

void stopPortal() {
  if (!portalActive) return;
  dnsServer.stop();
  WiFi.softAPdisconnect(true);
  portalActive = false;
  stopWebServer();
}

bool connectToSavedWiFi(unsigned long timeoutMs = 20000) {
  if (savedSsid.isEmpty()) return false;
  WiFi.mode(WIFI_STA);
  WiFi.begin(savedSsid.c_str(), savedPassword.c_str());
  Serial.print("Connecting to Wi-Fi SSID: "); Serial.println(savedSsid);

  unsigned long started = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - started < timeoutMs) {
    delay(250);              // only loop() waits; the Modbus task keeps running
    Serial.print('.');
  }
  Serial.println();
  if (WiFi.status() == WL_CONNECTED) {
    Serial.print("Wi-Fi connected. Status page: http://"); Serial.println(WiFi.localIP());
    return true;
  }
  Serial.println("Wi-Fi connection failed.");
  return false;
}

void startStatusServer() {
  portalActive = false;
  startWebServer();
}

void requestWiFiReset() {
  wifiPrefs.begin("wifi-config", false);
  wifiPrefs.clear();
  wifiPrefs.end();
  savedSsid = "";
  savedPassword = "";
  restartRequested = true;
  restartAtMs = millis() + 1500;
}

// =====================================================================
//                         CLOUD SYNC (Supabase)
// =====================================================================
// Copy registers under the mutex so the JSON is a consistent snapshot.
void snapshot(uint16_t *regs, uint8_t *bits) {
  xSemaphoreTake(dataMutex, portMAX_DELAY);
  memcpy(regs, furparba, sizeof(furparba));
  memcpy(bits, furparbba, sizeof(furparbba));
  xSemaphoreGive(dataMutex);
}

static inline uint16_t bitWord(const uint8_t *bits, uint8_t byteIndex) {
  return (uint16_t)bits[byteIndex] | ((uint16_t)bits[byteIndex + 1] << 8);
}

void addKV(String &s, const char *key, uint32_t value) {
  s += '"'; s += key; s += "\":"; s += value; s += ',';
}

void buildLive(String &s) {
  static uint16_t r[REG_COUNT];
  static uint8_t b[BIT_BYTES];
  snapshot(r, b);

  s.reserve(s.length() + 900);
  s += '{';
  addKV(s, "seq", ++syncSeq);
  addKV(s, "uptime_s", millis() / 1000);
  addKV(s, "mb_frames", mbStats.frames);
  addKV(s, "mb_crc_err", mbStats.crcErrors);
  addKV(s, "mb_last_s", mbStats.lastFrameMs ? (millis() - mbStats.lastFrameMs) / 1000 : 0xFFFFFFFFUL);
  addKV(s, "idc", r[IDC_ACTUAL_VALUE]);
  addKV(s, "idc1", r[IDC1_ACTUAL_VALUE]);
  addKV(s, "idc2", r[IDC2_ACTUAL_VALUE]);
  addKV(s, "vmf", r[VMF_ACTUAL_VALUE]);
  addKV(s, "imf", r[IMF_ACTUAL_VALUE]);
  addKV(s, "imf1", r[IMF1_ACTUAL_VALUE]);
  addKV(s, "imf2", r[IMF2_ACTUAL_VALUE]);
  addKV(s, "power", r[POWER_ACTUAL_VALUE]);
  addKV(s, "freq", r[FREQ_ACTUAL_VALUE]);
  addKV(s, "tot", r[ACTUAL_TOT_VALUE]);
  addKV(s, "prv", r[PRV_ACTUAL_VALUE]);
  addKV(s, "sc_dc", r[SC_DC_ACTUAL_VALUE]);
  addKV(s, "el_x100", r[EL_RMS_VALUEX100]);
  addKV(s, "dita", r[ACTUAL_DITA_VALUE]);
  addKV(s, "ditb", r[ACTUAL_DITB_VALUE]);
  addKV(s, "ditb1", r[ACTUAL_DITB1_VALUE]);
  addKV(s, "trip", (b[B_TRIP >> 3] >> (B_TRIP & 7)) & 1);
  addKV(s, "ready", (b[B_READY >> 3] >> (B_READY & 7)) & 1);
  addKV(s, "mains_on", (b[B_MAINS_ON >> 3] >> (B_MAINS_ON & 7)) & 1);
  addKV(s, "heat_on", (b[B_HEAT_ON_LTCH >> 3] >> (B_HEAT_ON_LTCH & 7)) & 1);
  s += "\"control\":[";
  for (uint8_t k = 0; k < 3; k++) { if (k) s += ','; s += bitWord(b, 2 * k); }
  s += "],\"status\":[";
  for (uint8_t k = 0; k < 9; k++) { if (k) s += ','; s += bitWord(b, 6 + 2 * k); }
  s += "]}";
}

void buildRegisterDump(String &s) {
  static uint16_t r[REG_COUNT];
  static uint8_t b[BIT_BYTES];
  snapshot(r, b);

  s.reserve(s.length() + 1600);
  s += "{\"uptime_s\":"; s += millis() / 1000;
  s += ",\"regs\":[";
  for (uint16_t i = 0; i < REG_COUNT; i++) { if (i) s += ','; s += r[i]; }
  s += "],\"coils_hex\":\"";
  char hx[3];
  for (uint16_t i = 0; i < BIT_BYTES; i++) { snprintf(hx, sizeof(hx), "%02X", b[i]); s += hx; }
  s += "\"}";
}

// ---------------- server requests (from table write_requests) ----------------
// Tiny parser for the flat JSON this sketch accepts (no extra library needed).
// Finds "key" and returns the index just after its ':' (or -1).
int jsonKeyPos(const String &s, const char *key) {
  String k = String('"') + key + '"';
  int p = s.indexOf(k);
  if (p < 0) return -1;
  p += k.length();
  while (p < (int)s.length() && (s[p] == ' ' || s[p] == '\t')) p++;
  if (p >= (int)s.length() || s[p] != ':') return -1;
  p++;
  while (p < (int)s.length() && (s[p] == ' ' || s[p] == '\t')) p++;
  return p;
}

// Parses one integer (or true/false) at s[p]; advances p. False if not a number.
bool jsonParseInt(const String &s, int &p, long &out) {
  if (s.startsWith("true", p))  { out = 1; p += 4; return true; }
  if (s.startsWith("false", p)) { out = 0; p += 5; return true; }
  const char *start = s.c_str() + p;
  char *end = nullptr;
  out = strtol(start, &end, 10);
  if (end == start) return false;
  p += end - start;
  return true;
}

bool jsonGetLong(const String &s, const char *key, long &out) {
  int p = jsonKeyPos(s, key);
  return p >= 0 && jsonParseInt(s, p, out);
}

// Reads "key":[n,n,...]. Returns count, -1 if missing/malformed, -2 if more than maxCount.
int jsonGetArray(const String &s, const char *key, long *out, int maxCount) {
  int p = jsonKeyPos(s, key);
  if (p < 0 || s[p] != '[') return -1;
  p++;
  int n = 0;
  for (;;) {
    while (p < (int)s.length() && (s[p] == ' ' || s[p] == '\t' || s[p] == '\r' || s[p] == '\n')) p++;
    if (p < (int)s.length() && s[p] == ']') return n;
    if (n >= maxCount) return -2;
    if (!jsonParseInt(s, p, out[n])) return -1;
    n++;
    while (p < (int)s.length() && s[p] == ' ') p++;
    if (p < (int)s.length() && s[p] == ',') { p++; continue; }
    if (p < (int)s.length() && s[p] == ']') return n;
    return -1;
  }
}

// Answers waiting to go out with the next sync.
const int ACK_QUEUE_SIZE = 16;
String ackQueue[ACK_QUEUE_SIZE];
int ackCount = 0;

void queueAck(const String &a) {
  if (ackCount == ACK_QUEUE_SIZE) {               // full: drop the oldest
    for (int i = 1; i < ACK_QUEUE_SIZE; i++) ackQueue[i - 1] = ackQueue[i];
    ackCount--;
  }
  ackQueue[ackCount++] = a;
}

void publishAck(bool ok, long id, bool hasId, const String &body) {
  String a;
  a.reserve(body.length() + 64);
  a += "{\"ok\":"; a += ok ? "true" : "false";
  if (hasId) { a += ",\"id\":"; a += id; }
  if (body.length()) { a += ','; a += body; }
  a += '}';
  queueAck(a);
}

// Reads "key":"text" (no escapes needed for our commands).
bool jsonGetString(const String &s, const char *key, String &out) {
  int p = jsonKeyPos(s, key);
  if (p < 0 || s[p] != '"') return false;
  int e = s.indexOf('"', p + 1);
  if (e < 0) return false;
  out = s.substring(p + 1, e);
  return true;
}

void handleCommand(String cmd, long id, bool hasId) {
  cmd.toLowerCase();
  if (cmd == "publish") {
    forceRegsLog = true;
  } else if (cmd == "restart") {
    restartRequested = true;                  // reconnect Wi-Fi (after this ack is sent)
    restartAtMs = millis() + 3000;
  } else if (cmd == "resetwifi") {
    requestWiFiReset();                       // forget Wi-Fi, open the setup portal
    restartAtMs = millis() + 3000;
  } else if (cmd != "status") {
    publishAck(false, id, hasId, "\"error\":\"unknown command\"");
    return;
  }
  publishAck(true, id, hasId, "\"op\":\"cmd\",\"cmd\":\"" + cmd + "\"");
}

void handleServerRequest(const String &msg) {
  static long vals[256];
  long id = 0, start = 0, count = 0, one = 0;
  bool hasId = jsonGetLong(msg, "id", id);
  String cmd;
  if (jsonGetString(msg, "cmd", cmd)) { handleCommand(cmd, id, hasId); return; }
  bool isReg = jsonGetLong(msg, "reg", start);
  bool isCoil = !isReg && jsonGetLong(msg, "coil", start);
  if (!isReg && !isCoil) { publishAck(false, id, hasId, "\"error\":\"need reg or coil\""); return; }

  const char *type = isReg ? "reg" : "coil";
  const long limit = isReg ? (long)REG_COUNT : (long)COIL_COUNT;
  const int maxWrite = isReg ? 123 : 256;

  int n;
  if (jsonGetLong(msg, "value", one)) { vals[0] = one; n = 1; }
  else n = jsonGetArray(msg, "values", vals, maxWrite);

  String err;
  if (n == -2) err = "too many values";
  else if (n == -1 && jsonKeyPos(msg, "values") >= 0) err = "bad values array";
  else if (n == 0) err = "empty values";

  if (err.length()) { publishAck(false, id, hasId, "\"error\":\"" + err + "\""); return; }

  // ---------- READ ----------
  if (n == -1) {
    if (!jsonGetLong(msg, "count", count)) count = 1;
    if (count < 1 || count > (isReg ? 125 : 256)) err = "bad count";
    else if (start < 0 || start + count > limit) err = "address out of range";
    if (err.length()) { publishAck(false, id, hasId, "\"error\":\"" + err + "\""); return; }

    String body;
    body.reserve(count * 7 + 48);
    body += "\"op\":\"read\",\"type\":\""; body += type; body += "\",\"start\":"; body += start;
    body += ",\"values\":[";
    xSemaphoreTake(dataMutex, portMAX_DELAY);
    for (long i = 0; i < count; i++) {
      if (i) body += ',';
      if (isReg) body += furparba[start + i];
      else body += (int)getBit(start + i);
    }
    xSemaphoreGive(dataMutex);
    body += ']';
    publishAck(true, id, hasId, body);
    return;
  }

  // ---------- WRITE ----------
  if (!err.length() && !ALLOW_REMOTE_WRITE) err = "remote write disabled";
  if (!err.length() && (start < 0 || start + n > limit)) err = "address out of range";
  for (int i = 0; !err.length() && i < n; i++) {
    if (isReg && (vals[i] < 0 || vals[i] > 65535)) err = "value out of 0..65535";
    if (!isReg && vals[i] != 0 && vals[i] != 1) err = "coil value must be 0 or 1";
  }
  if (err.length()) { publishAck(false, id, hasId, "\"error\":\"" + err + "\""); return; }

  bool saveNow;
  xSemaphoreTake(dataMutex, portMAX_DELAY);
  for (int i = 0; i < n; i++) {
    if (isReg) furparba[start + i] = (uint16_t)vals[i];
    else setBit(start + i, vals[i] != 0);
  }
  saveNow = consumeSaveRequest();
  runFormulae();                           // keep calculated registers consistent
  xSemaphoreGive(dataMutex);

  bool saved = saveNow ? saveParamsNow() : false;

  String body = "\"op\":\"write\",\"type\":\"";
  body += type; body += "\",\"start\":"; body += start; body += ",\"count\":"; body += n;
  if (saveNow) { body += ",\"saved\":"; body += saved ? "true" : "false"; }
  publishAck(true, id, hasId, body);
  Serial.printf("Server wrote %d %s(s) at %ld%s\n", n, type, start, saveNow ? " + save" : "");
  forceRegsLog = true;                     // log the new values with the next sync
}

// ---------------- one HTTPS call: send data + acks, receive requests ----------------
// Calls handleServerRequest() for every {...} object inside "writes":[ ... ].
int processWrites(const String &resp) {
  int p = jsonKeyPos(resp, "writes");
  if (p < 0 || resp[p] != '[') return 0;
  int n = 0;
  int end = resp.indexOf(']', p);              // request objects contain no nested [] except values
  for (;;) {
    int o = resp.indexOf('{', p);
    if (o < 0) break;
    int c = resp.indexOf('}', o);              // request objects are flat
    if (c < 0) break;
    String obj = resp.substring(o, c + 1);
    Serial.print("Server request: "); Serial.println(obj);
    handleServerRequest(obj);
    n++;
    p = c + 1;
    end = resp.indexOf(']', p);
    int next = resp.indexOf('{', p);
    if (next < 0 || (end >= 0 && end < next)) break;
  }
  return n;
}

bool cloudSync() {
  bool logLive = forceRegsLog || millis() - lastLiveLogMs >= LIVE_LOG_PERIOD_MS || lastLiveLogMs == 0;
  bool hmiChanged = hmiWroteFlag && millis() - lastRegsLogMs >= HMI_CHANGE_MIN_MS;
  bool sendRegs = forceRegsLog || hmiChanged || millis() - lastRegsLogMs >= REGS_LOG_PERIOD_MS;
  int acksSent = ackCount;

  String body;
  body.reserve(3000);
  body += "{\"device\":\""; body += deviceId; body += '"';
  if (bootEventPending) body += ",\"event\":\"boot\"";
  body += ",\"live\":"; buildLive(body);
  if (logLive) body += ",\"log\":true";
  if (sendRegs) { body += ",\"registers\":"; buildRegisterDump(body); }
  if (acksSent) {
    body += ",\"acks\":[";
    for (int i = 0; i < acksSent; i++) { if (i) body += ','; body += ackQueue[i]; }
    body += ']';
  }
  body += '}';

  if (!http.begin(cloudClient, SYNC_URL)) { lastSyncHttpCode = -100; return false; }
  http.setTimeout(SYNC_TIMEOUT_MS);
  http.addHeader("Content-Type", "application/json");
  http.addHeader("x-device-id", deviceId);
  http.addHeader("x-device-token", DEVICE_TOKEN);
  int code = http.POST(body);
  String resp = (code > 0) ? http.getString() : String();
  http.end();
  lastSyncHttpCode = code;

  if (code != 200) {
    Serial.printf("Cloud sync failed: HTTP %d %s\n", code, code < 0 ? http.errorToString(code).c_str() : resp.c_str());
    return false;
  }

  // Delivered: drop the acks we sent, mark what was logged.
  for (int i = acksSent; i < ackCount; i++) ackQueue[i - acksSent] = ackQueue[i];
  ackCount -= acksSent;
  bootEventPending = false;
  if (logLive) lastLiveLogMs = millis();
  if (sendRegs) { lastRegsLogMs = millis(); forceRegsLog = false; hmiWroteFlag = false; }
  lastSyncOkMs = millis();

  int n = processWrites(resp);
  if (n > 0 || ackCount > 0) fastSyncUntilMs = millis() + FAST_SYNC_WINDOW_MS;
  return true;
}

// =====================================================================
//                            SETUP / LOOP
// =====================================================================
void setup() {
  Serial.begin(115200);
  delay(300);

  dataMutex = xSemaphoreCreateMutex();
  saveMutex = xSemaphoreCreateMutex();
  restoreParams();
  startModbus();                     // HMI link runs from here on, Wi-Fi or not

  uint64_t mac = ESP.getEfuseMac();
  char idBuf[24];
  snprintf(idBuf, sizeof(idBuf), "esp32-hmi-%06lX", (unsigned long)(mac >> 24) & 0xFFFFFFUL);
  deviceId = idBuf;
  Serial.print("Device ID: "); Serial.println(deviceId);

  if (CLOUD_TLS_INSECURE) cloudClient.setInsecure();
  else cloudClient.setCACert(CLOUD_ROOT_CA);
  http.setReuse(true);                 // keep the TLS connection open between syncs

  configureWebRoutes();

  wifiPrefs.begin("wifi-config", true);
  savedSsid = wifiPrefs.getString("ssid", "");
  savedPassword = wifiPrefs.getString("password", "");
  wifiPrefs.end();

  if (savedSsid.isEmpty()) {
    Serial.println("No saved Wi-Fi credentials. Starting setup portal.");
    startPortal();
  } else if (connectToSavedWiFi()) {
    startStatusServer();
  } else {
    Serial.println("Saved credentials failed; opening setup portal.");
    startPortal();
  }
}

void loop() {
  if (portalActive) dnsServer.processNextRequest();
  if (webServerStarted) server.handleClient();

  if (restartRequested && (long)(millis() - restartAtMs) >= 0) {
    restartRequested = false;
    http.end();
    cloudClient.stop();
    stopPortal();
    stopWebServer();
    if (savedSsid.isEmpty()) {
      WiFi.disconnect(true, true);
      delay(250);
      startPortal();
    } else {
      WiFi.disconnect(true, false);
      delay(250);
      if (connectToSavedWiFi()) {
        startStatusServer();
      } else {
        startPortal();
      }
    }
  }

  if (!portalActive && WiFi.status() != WL_CONNECTED && !savedSsid.isEmpty()) {
    if (millis() - lastWiFiAttemptMs >= 10000) {
      lastWiFiAttemptMs = millis();
      Serial.println("Wi-Fi disconnected; retrying saved network...");
      WiFi.mode(WIFI_STA);
      WiFi.begin(savedSsid.c_str(), savedPassword.c_str());
    }
  }

  if (WiFi.status() == WL_CONNECTED && !portalActive) {
    unsigned long period = (long)(fastSyncUntilMs - millis()) > 0 ? FAST_SYNC_MS : SYNC_PERIOD_MS;
    if (lastSyncMs == 0 || millis() - lastSyncMs >= period) {
      lastSyncMs = millis();
      cloudSync();
    }
  }

  delay(2);
}
