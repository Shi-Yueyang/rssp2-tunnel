/*
 * peer.c - RSSP-2 reference peer for rssp2d end-to-end tests.
 *
 * Built directly from this repository's ref_code/ (native CFM, Protocol_type=137
 * => MASL_ONLY). The peer can act as the passive (server) or active (client)
 * side of an AU1/AU2/AU3/AR handshake and exchanges raw application bytes with
 * the tool.
 *
 * Usage:
 *   peer --role server --port 4021 --local-id 040506 --remote-id 010203 \
 *        --saf 2 --key 00112233445566778899aabbccddeeff \
 *        [--recv out.bin] [--send in.bin] [--duration 30]
 *
 * The key is hex text; spaces, colons and dashes are ignored.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "GM_RSSP2_APP_API.h"
#include "GM_RSSP2_CFM_Interface.h"
#include "GM_RSSP2_TCP_Interface.h"
#include "GM_RSSP2_TCP_API.h"
#include "GM_RSSP2_TCP_Manage.h"
#include "GM_RSSP2_CFM_API.h"
#include "GM_RSSP2_SFM_MASL_Implement.h"

#ifdef WIN32
#include <windows.h>
#define SLEEP_MS(ms) Sleep(ms)
#else
#include <unistd.h>
#define SLEEP_MS(ms) usleep((ms) * 1000)
#endif

#define MEM_POOL_SIZE (128U * 1024U * 1024U)
#define MAX_USER_DATA 1348

static uint8_t g_memPool[MEM_POOL_SIZE];

static int g_saf = 2;
static int g_recvLen = 0;
static int g_macLen = 16;

static FILE* g_recvFile = NULL;
static unsigned long long g_recvTotal = 0;
static unsigned long long g_sendTotal = 0;

static int g_forceConnected = 0;   /* set once we have queued or received data */
static int g_verbose = 0;

/* Names for the reason codes the harness is expected to produce, so the log
 * is readable evidence for the implementation gates. */
static const char* err_name(unsigned long e)
{
    switch (e)
    {
    case 0xB0101004UL: return "ALE_Proc_Rcvd_AU1_PKT_Err04 (AU1 CTCS-ID mismatch)";
    case 0xB0101005UL: return "ALE_Proc_Rcvd_AU1_PKT_Err05 (duplicate AU1 filtered)";
    case 0xB0101006UL: return "ALE_Proc_Rcvd_AU1_PKT_Err06 (illegal AU1)";
    case 0xB0101104UL: return "ALE_Proc_Rcvd_AU2_PKT_Err04 (AU2 CTCS-ID mismatch)";
    case 0xB0101902UL: return "CFM_Process_TCP_Rcvd_Dat_Err02 (receive timeout)";
    case 0xB0102604UL: return "CFM_Process_SFM_Mng_Req_Err04 (state/byte-count mismatch)";
    case 0xB0160302UL: return "Conn_Send_Sock_Dat_Err02 (no socket for channel)";
    case 0xB0161E02UL: return "Close_Con_Socket_02 (socket mutex failed)";
    case 0xB0010B03UL: return "SFM_Process_CFM_Event_Disconnect_Ind_Err03 (peer disconnected)";
    case 0xB0032301UL: return "SFM_Interface_MASL_Client_Connecting_timeout_Err01 (handshake timeout)";
    case 0xB0051303UL: return "MASL_Impt_Data_Indication_AU2_Err03 (AU2 MAC rejected)";
    case 0xB0051803UL: return "MASL_Impt_Server_Data_Indication_Err03 (server expected AU3)";
    case 0xB0051903UL: return "MASL_Impt_Client_Data_Indication_Err03 (DT MAC rejected)";
    case 0xB0091D02UL: return "MASL handshake aborted";
    }
    return "";
}

static void log_reason(unsigned long errNo, int a1, int a2, int a3, int a4, int a5, int a6)
{
    if (g_verbose)
    {
        fprintf(stderr, "[peer] err 0x%08lx %-62s args %d %d %d %d %d %d\n",
                errNo, err_name(errNo), a1, a2, a3, a4, a5, a6);
    }
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Parse "aabbcc", "aa:bb:cc", "aa bb cc" into bytes. Returns byte count or -1. */
static int parse_hex(const char* text, uint8_t* out, int outMax)
{
    int n = 0;
    int hi = -1;

    for (; *text; text++)
    {
        int v;
        if (*text == ' ' || *text == ':' || *text == '-' || *text == '\t')
        {
            continue;
        }
        v = hex_nibble(*text);
        if (v < 0)
        {
            return -1;
        }
        if (hi < 0)
        {
            hi = v;
        }
        else
        {
            if (n >= outMax) return -1;
            out[n++] = (uint8_t)((hi << 4) | v);
            hi = -1;
        }
    }
    if (hi >= 0) return -1;
    return n;
}

/* ref_code's INI hex reader advances five characters per byte, so each
 * "0xNN" group must be followed by exactly one separator character. */
static void to_ini_hex(const uint8_t* bytes, int len, char* out, int outMax)
{
    int i;
    int pos = 0;
    out[0] = 0;
    for (i = 0; i < len; i++)
    {
        pos += snprintf(out + pos, (size_t)(outMax - pos), "0x%02X ", bytes[i]);
        if (pos >= outMax - 6) break;
    }
}

static void usage(void)
{
    fprintf(stderr,
        "usage: peer --role server|client --port N --local-id HEX --remote-id HEX\n"
        "            --saf 1|2 --key HEX [--local-id-type N] [--remote-id-type N]\n"
        "            [--recv FILE] [--send FILE] [--echo]\n"
        "            [--duration SEC] [--greet TEXT] [--di-after SEC] [--verbose]\n");
}

static int read_file(const char* path, uint8_t** out, size_t* outLen)
{
    FILE* f = fopen(path, "rb");
    long sz;
    uint8_t* buf;

    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    sz = ftell(f);
    if (sz < 0) { fclose(f); return -1; }
    rewind(f);
    buf = (uint8_t*)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return -1; }
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return -1; }
    fclose(f);
    *out = buf;
    *outLen = (size_t)sz;
    return 0;
}

/* The reference stack keeps CFM and TCP state in separate layers and expects
 * the integrator to shuttle the two state buffers between them. The CASCO
 * product does this in its own main loop; without it a client never learns
 * that CFM wants a TCP connection. */
static void cfm_tcp_state_sync(void)
{
    uint8_t buf[512];
    uint32_t len;
    GM_RSSP2_BOOL r1, r2;
    uint32_t len1;
    static unsigned long calls;

    len = (uint32_t)sizeof(buf);
    r1 = GM_RSSP2_CFM_Interface_Get_State_To_TCP(buf, &len);
    len1 = len;
    if (GM_RSSP2_TRUE == r1)
    {
        GM_RSSP2_TCP_Interface_Set_State_From_CFM(buf, len);
    }

    len = (uint32_t)sizeof(buf);
    r2 = GM_RSSP2_TCP_Interface_Get_State_To_CFM(buf, &len);
    if (GM_RSSP2_TRUE == r2)
    {
        GM_RSSP2_CFM_Interface_Set_State_From_TCP(buf, len);
    }

    ++calls;
    if (getenv("PEER_SYNCLOG") && ((calls <= 3UL) || ((calls % 50UL) == 0UL)))
    {
        unsigned k;
        fprintf(stderr, "[peer] sync#%lu cfm2tcp=%d/%u tcp2cfm=%d/%u hex=",
                calls, (int)r1, (unsigned)len1, (int)r2, (unsigned)len);
        for (k = 0; k < len && k < 16; k++) fprintf(stderr, "%02X", buf[k]);
        fprintf(stderr, "\n");
    }
}

/* Forward the inter-layer data queues. CFM enqueues outgoing ALEPKTs in its
 * per-channel C2T queues and the TCP layer owns the sockets and receive
 * buffers; nothing inside ref_code pumps these queues, so the integrator's
 * main loop must. Without this, CFM builds AU1 and it never reaches a socket. */
static void inter_data_pump(void)
{
    uint8_t buf[MAX_SAFETY_PROTOCOL_DATA_LEN + 64];
    uint32_t len;
    int32_t isOver;
    unsigned long moved;
    static unsigned long c2tTotal, t2cTotal, logCalls, qCalls;

    if (getenv("PEER_QLOG") && (0UL == (qCalls % 10UL)))
    {
        RSSP2_Object_struct* o = GM_RSSP2_Get_Object();
        if (o && o->CFM_Cnction_Nodes)
        {
            unsigned short idx[32];
            int k;
            int n = (int)GM_RSSP2_GetSeqIndx(idx, CFM_Connection_List);
            for (k = 0; k < n && k < 32; k++)
            {
                RSSP2_CFM_Connection_struct* c = o->CFM_Cnction_Nodes + idx[k];
                fprintf(stderr, "[peer] q cfm[%u] state=%u tcpstate=%u chnst=0x%02X chn=%d q=%d/%u\n",
                        (unsigned)idx[k], (unsigned)c->CFM_State, (unsigned)c->TCP_State,
                        (unsigned)c->tcp_state_each_chn, (int)c->ALE_Object.channel_In_Use,
                        (int)c->send_TCP_PKT_MQ[0].count,
                        (unsigned)c->send_TCP_PKT_MQ[0].MQ_size);
            }
        }
        qCalls = 0;
    }
    qCalls++;

    moved = 0;
    for (;;)
    {
        len = (uint32_t)sizeof(buf);
        isOver = 0;
        if (GM_RSSP2_TRUE != GM_RSSP2_ReadInterData(buf, &len, &isOver, TYPE_C2T))
        {
            break;
        }
        if (GM_RSSP2_TRUE == isOver || 0U == len)
        {
            break;
        }
        if (GM_RSSP2_TRUE == GM_RSSP2_WriteInterData(buf, len, TYPE_C2T))
        {
            moved += len;
        }
        if (moved > (MAX_SAFETY_PROTOCOL_DATA_LEN * 64UL)) break;
    }
    c2tTotal += moved;

    moved = 0;
    for (;;)
    {
        len = (uint32_t)sizeof(buf);
        isOver = 0;
        if (GM_RSSP2_TRUE != GM_RSSP2_ReadInterData(buf, &len, &isOver, TYPE_T2C))
        {
            break;
        }
        if (GM_RSSP2_TRUE == isOver || 0U == len)
        {
            break;
        }
        if (getenv("PEER_PKTLOG"))
        {
            uint32_t i;
            fprintf(stderr, "[peer] t2c rx %u bytes:", (unsigned)len);
            for (i = 0U; i < len && i < 64U; i++)
            {
                fprintf(stderr, " %02x", (unsigned)buf[i]);
            }
            fprintf(stderr, "\n");
        }
        if (GM_RSSP2_TRUE == GM_RSSP2_WriteInterData(buf, len, TYPE_T2C))
        {
            moved += len;
        }
        if (moved > (MAX_SAFETY_PROTOCOL_DATA_LEN * 64UL)) break;
    }
    t2cTotal += moved;

    if (getenv("PEER_PUMPLOG") && ((c2tTotal + t2cTotal) > 0UL) && (0UL == (logCalls % 20UL)))
    {
        fprintf(stderr, "[peer] pump c2t=%lu t2c=%lu\n", c2tTotal, t2cTotal);
    }
    logCalls++;
}

/* True when at least one SFM connection has completed the MASL handshake.
 * An application should not hand data to the library before that: SndData
 * accepts data while disconnected, but queued messages can race the
 * handshake and leave the peer with stale nonces. */
static int secure_connected(void)
{
    RSSP2_Object_struct* o = GM_RSSP2_Get_Object();
    int k;
    if (!o || !o->SFM_Cnction_Nodes) return 0;
    for (k = 0; k < 8; k++)
    {
        RSSP2_SFM_Connection_struct* s = o->SFM_Cnction_Nodes + k;
        if (s->pNodeCnf && s->MASL_State == Layer_State_Connected) return 1;
    }
    return 0;
}

/* Send one application chunk.
 *
 * With RSSP2_SNDPROC_ON_USRDATA_MEM the stack builds the packet in place in the
 * caller's buffer: it writes the 6-byte MAC header immediately before the data
 * pointer, the 10-byte ALE header before the SAPDU (which sits one byte before
 * the data pointer), and the MAC (16 bytes with SM4) immediately after the
 * payload. Passing a pointer into one long source buffer therefore lets the
 * MAC of one chunk overwrite the first 16 bytes of the next chunk before that
 * chunk is queued, and an under-sized scratch buffer lets the ALE header run
 * before its start. Reserve 32 bytes on each side. */
#define SND_HEADROOM 32U
#define SND_TAILROOM 32U

static int snd_data(uint32_t dst, const uint8_t* src, size_t n)
{
    static uint8_t scratch[SND_HEADROOM + MAX_USER_DATA + SND_TAILROOM];

    if (n == 0U || n > MAX_USER_DATA) return 0;
    memcpy(scratch + SND_HEADROOM, src, n);
    return GM_RSSP2_TRUE == GM_RSSP2_API_SndData(dst,
            (GM_RSSP2_UINT8*)(scratch + SND_HEADROOM), (GM_RSSP2_UINT16)n);
}

/* Echo mode: every application byte received from the peer is sent back.
 * Received payloads are appended to this buffer while draining the receive
 * queue and flushed afterwards, so the send is never re-entered from inside
 * a library callback. */
#define ECHO_BUF_SIZE (8U * 1024U * 1024U)
static int g_echo = 0;
static uint8_t g_echoBuf[ECHO_BUF_SIZE];
static size_t g_echoHead = 0; /* bytes appended */
static size_t g_echoTail = 0; /* bytes already sent */

static void echo_append(const uint8_t* p, size_t n)
{
    if (!g_echo || n == 0U) return;
    if (n > ECHO_BUF_SIZE - g_echoHead)
    {
        /* Compact the consumed prefix before giving up. */
        if (g_echoTail > 0U)
        {
            memmove(g_echoBuf, g_echoBuf + g_echoTail, g_echoHead - g_echoTail);
            g_echoHead -= g_echoTail;
            g_echoTail = 0U;
        }
        if (n > ECHO_BUF_SIZE - g_echoHead)
        {
            fprintf(stderr, "[peer] echo buffer full, dropping %u bytes\n", (unsigned)n);
            return;
        }
    }
    memcpy(g_echoBuf + g_echoHead, p, n);
    g_echoHead += n;
}

static void echo_flush(uint32_t dst)
{
    while (g_echoTail < g_echoHead && secure_connected())
    {
        size_t n = g_echoHead - g_echoTail;
        if (n > MAX_USER_DATA) n = MAX_USER_DATA;
        if (!snd_data(dst, g_echoBuf + g_echoTail, n)) break;
        g_echoTail += n;
    }
    if (g_echoTail == g_echoHead)
    {
        g_echoTail = 0U;
        g_echoHead = 0U;
    }
}

/* Diagnostic dump of the reference TCP layer's active connections. */
static void dump_tcp_layer(void)
{
    TCP_Object_struct* pTCP = GM_RSSP2_Get_TCPObject();
    int i;

    if (!pTCP || !pTCP->TcpCnctNode)
    {
        fprintf(stderr, "[peer] tcpobj=%p nodes=%p\n", (void*)pTCP,
                pTCP ? (void*)pTCP->TcpCnctNode : NULL);
        return;
    }
    fprintf(stderr, "[peer] tcpobj tasknums=%u rednum=%u cnct=%u\n",
            (unsigned)pTCP->TskNum, (unsigned)pTCP->Max_Red_Num,
            (unsigned)pTCP->CnctNums);
    {
        unsigned short idx[32];
        int n = (int)GM_RSSP2_GetSeqIndx(idx, CFM_Connection_List);
        int m = (int)GM_RSSP2_GetSeqIndx(idx + 16, TCP_Connection_List);
        fprintf(stderr, "[peer] lists cfm=%d[%u] tcp=%d[%u]\n", n,
                n > 0 ? (unsigned)idx[0] : 999u, m, m > 0 ? (unsigned)idx[16] : 999u);
    }
    {
        RSSP2_Object_struct* o = GM_RSSP2_Get_Object();
        if (o && o->CFM_Cnction_Nodes)
        {
            int k;
            for (k = 0; k < 8; k++)
            {
                RSSP2_CFM_Connection_struct* c = o->CFM_Cnction_Nodes + k;
                if (!c->pNodeCnf) continue;
                fprintf(stderr, "[peer] cfm[%d] state=%u auto=%d sn=%u sfm=%u\n",
                        k, (unsigned)c->CFM_State, (int)c->is_auto_open,
                        (unsigned)c->ALE_Object.last_send_ALEPKT_SN,
                        (unsigned)c->ALE_Object.last_ALEPKT_SN_To_SFM);
            }
        }
        if (o && o->SFM_Cnction_Nodes)
        {
            int k;
            for (k = 0; k < 8; k++)
            {
                RSSP2_SFM_Connection_struct* s = o->SFM_Cnction_Nodes + k;
                if (!s->pNodeCnf) continue;
                {
                    GM_RSSP2_UINT32 v0 = 0, v1 = 0, v2 = 0;
                    GM_RSSP2_VSN_GET_Callback_Fun(&v0, &v1, &v2);
                    fprintf(stderr, "[peer] sfm[%d] masl=%u sai=%u sub=%d auto=%d t0=%u now=%u to=%u rb=%02x%02x%02x%02x%02x%02x%02x%02x ra=%02x%02x%02x%02x%02x%02x%02x%02x\n",
                            k, (unsigned)s->MASL_State, (unsigned)s->SAI_State,
                            (int)s->MASL_Object.sub_status, (int)s->is_auto_open,
                            (unsigned)s->MASL_Object.connectReqTime, (unsigned)v0,
                            (unsigned)s->pNodeCnf->Connect_Time_Out,
                            s->MASL_Object.RB[0], s->MASL_Object.RB[1], s->MASL_Object.RB[2], s->MASL_Object.RB[3],
                            s->MASL_Object.RB[4], s->MASL_Object.RB[5], s->MASL_Object.RB[6], s->MASL_Object.RB[7],
                            s->MASL_Object.RA[0], s->MASL_Object.RA[1], s->MASL_Object.RA[2], s->MASL_Object.RA[3],
                            s->MASL_Object.RA[4], s->MASL_Object.RA[5], s->MASL_Object.RA[6], s->MASL_Object.RA[7]);
                }
            }
        }
    }
    for (i = 0; i < 8; i++)
    {
        TCP_Connection_struct* c = pTCP->TcpCnctNode + i;
        if (!c->pNodeCnf) continue;
        fprintf(stderr, "[peer] tcp[%d] state=%u chn=%d sock=%d/%d/%d/%d tsk=%u/%u inuse=%u q=%d/%u\n",
                i, (unsigned)c->TCP_State, (int)c->channel_In_Use,
                (int)c->socket_mng_obj[0].socket, (int)c->socket_mng_obj[1].socket,
                (int)c->socket_mng_obj[2].socket, (int)c->socket_mng_obj[3].socket,
                (unsigned)c->pNodeCnf->TCP_Config.TskNo,
                (unsigned)c->pNodeCnf->TCP_Config.TskInx,
                (unsigned)c->pNodeCnf->TCP_Config.InuseNum,
                (int)c->send_TCP_PKT_MQ[0].count,
                (unsigned)c->send_TCP_PKT_MQ[0].MQ_size);
    }
}

static int64_t now_ms(void)
{
#ifdef WIN32
    return (int64_t)GetTickCount64();
#else
    {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    }
#endif
}

int main(int argc, char** argv)
{
    const char* role = NULL;
    const char* localIdText = NULL;
    const char* remoteIdText = NULL;
    const char* keyText = NULL;
    const char* recvPath = NULL;
    const char* sendPath = NULL;
    const char* greetText = NULL;
    int port = 0;
    int duration = 30;
    int diAfter = 0;
    int diSent = 0;
    int isServer = 0;
    int localIdType = 0;
    int remoteIdType = 0;

    uint32_t localId = 0;
    uint32_t remoteId = 0;
    uint32_t localFull = 0;
    uint32_t remoteFull = 0;
    uint8_t key[32];
    int keyLen = 0;
    char keyIni[256];
    char ini[8192];
    uint32_t memLen = MEM_POOL_SIZE;

    uint8_t* sendBuf = NULL;
    size_t sendLen = 0;
    size_t sendOff = 0;
    size_t greetOff = 0;
    size_t greetLen = 0;
    int greeted = 0;

    int64_t startMs;
    int64_t lastReportMs = 0;

    int i;

    for (i = 1; i < argc; i++)
    {
        const char* a = argv[i];
        if (strcmp(a, "--role") == 0 && i + 1 < argc) role = argv[++i];
        else if (strcmp(a, "--port") == 0 && i + 1 < argc) port = atoi(argv[++i]);
        else if (strcmp(a, "--local-id") == 0 && i + 1 < argc) localIdText = argv[++i];
        else if (strcmp(a, "--remote-id") == 0 && i + 1 < argc) remoteIdText = argv[++i];
        else if (strcmp(a, "--local-id-type") == 0 && i + 1 < argc) localIdType = atoi(argv[++i]);
        else if (strcmp(a, "--remote-id-type") == 0 && i + 1 < argc) remoteIdType = atoi(argv[++i]);
        else if (strcmp(a, "--saf") == 0 && i + 1 < argc) g_saf = atoi(argv[++i]);
        else if (strcmp(a, "--key") == 0 && i + 1 < argc) keyText = argv[++i];
        else if (strcmp(a, "--recv") == 0 && i + 1 < argc) recvPath = argv[++i];
        else if (strcmp(a, "--send") == 0 && i + 1 < argc) sendPath = argv[++i];
        else if (strcmp(a, "--greet") == 0 && i + 1 < argc) greetText = argv[++i];
        else if (strcmp(a, "--duration") == 0 && i + 1 < argc) duration = atoi(argv[++i]);
        else if (strcmp(a, "--di-after") == 0 && i + 1 < argc) diAfter = atoi(argv[++i]);
        else if (strcmp(a, "--echo") == 0) g_echo = 1;
        else if (strcmp(a, "--verbose") == 0) g_verbose = 1;
        else if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) { usage(); return 0; }
        else { fprintf(stderr, "unknown argument: %s\n", a); usage(); return 2; }
    }

    if (!role || !localIdText || !remoteIdText || !keyText || port <= 0)
    {
        usage();
        return 2;
    }
    isServer = (strcmp(role, "server") == 0);
    if (!isServer && strcmp(role, "client") != 0)
    {
        fprintf(stderr, "role must be server or client\n");
        return 2;
    }
    if (g_saf != 1 && g_saf != 2)
    {
        fprintf(stderr, "saf must be 1 (3DES) or 2 (SM4)\n");
        return 2;
    }
    /* Any byte value is allowed except the reserved 3: the full type goes into
     * the 4-byte ALE CTCS-ID fields, while the SAPDU/MAC carry its low three
     * bits, as the reference stack does. */
    if (localIdType < 0 || localIdType > 255 || localIdType == 3 ||
        remoteIdType < 0 || remoteIdType > 255 || remoteIdType == 3)
    {
        fprintf(stderr, "CTCS-ID type must be 0..255 and not 3\n");
        return 2;
    }

    localId = (uint32_t)strtoul(localIdText, NULL, 16);
    remoteId = (uint32_t)strtoul(remoteIdText, NULL, 16);
    /* The reference stack compares the full 4-byte ALE CTCS-ID fields against
     * the configured values. Real peers put the device type in the high byte,
     * so configure the same full value here: type<<24 | 24-bit ID. */
    localFull = ((uint32_t)localIdType << 24) | (localId & 0x00FFFFFFU);
    remoteFull = ((uint32_t)remoteIdType << 24) | (remoteId & 0x00FFFFFFU);
    keyLen = parse_hex(keyText, key, (int)sizeof(key));
    if (keyLen != (g_saf == 1 ? 24 : 16))
    {
        fprintf(stderr, "key for saf=%d must be %d bytes, got %d\n",
                g_saf, g_saf == 1 ? 24 : 16, keyLen);
        return 2;
    }
    to_ini_hex(key, keyLen, keyIni, (int)sizeof(keyIni));

    /* Optional payload the peer sends once the secure connection is up. */
    if (greetText)
    {
        greetLen = strlen(greetText);
    }
    if (sendPath)
    {
        if (read_file(sendPath, &sendBuf, &sendLen) != 0)
        {
            fprintf(stderr, "cannot read %s\n", sendPath);
            return 2;
        }
    }
    if (recvPath)
    {
        g_recvFile = fopen(recvPath, "wb");
        if (!g_recvFile)
        {
            fprintf(stderr, "cannot open %s for writing\n", recvPath);
            return 2;
        }
    }

    /* One CON section, one SFM connection. Protocol_type 137 is the native
     * ALE/AU1/AU2 variant with MASL_ONLY (no SAI). */
    snprintf(ini, sizeof(ini),
        "[RSSP2_GLOBAL]\n"
        "Protocol_type=137\n"
        "Local_CTCS_ID=%08X\n"
        "Local_CTCS_ID_TYPE=0x%02X\n"
        "CFM_connection_Nums=1\n"
        "SFM_connection_Nums=1\n"
        "APPLICATION_CYCLE_DURATION=50\n"
        "SFM_U2L_Manage_MQ_Size_per_connection=100\n"
        /* Data queues are drained once per main-loop iteration while a bulk
         * sender can enqueue a whole burst per iteration; 100 entries is less
         * than one 10 ms burst of the tunnel's scheduler plus an echo burst,
         * and a full queue drops the oldest message. */
        "SFM_U2L_Data_MQ_Size_per_connection=1024\n"
        "SFM_L2U_Manage_MQ_Size_per_connection=100\n"
        "SFM_L2U_Data_MQ_Size_per_connection=1024\n"
        "CFM_U2L_Manage_MQ_Size_per_connection=100\n"
        "CFM_U2L_Data_MQ_Size_per_connection=1024\n"
        "CFM_L2U_Manage_MQ_Size_per_connection=100\n"
        "CFM_L2U_Data_MQ_Size_per_connection=1024\n"
        "QOS=0\n"
        /* A real RSSP-2 device on this network sends application type 0x10;
         * the CFM receive path compares incoming byte 3 with this value. */
        "Local_applicationType=0x10\n"
        "task_Nums=1\n"
        "socket_maintain_sleeptime=10\n"
        "socket_maintain_priority=0\n"
        "socket_maintain_stack_size=0\n"
        "gMax_UserDat_Per_Cycle=100\n"
        "\n"
        "[CON_0]\n"
        "Protocol_type=137\n"
        "Local_CTCS_ID=%08X\n"
        "Local_CTCS_ID_TYPE=0x%02X\n"
        "CTCS_ID=%08X\n"
        "CTCS_IdType=0x%02X\n"
        "SFM_connection_Nums=1\n"
        "isServer_SFM=%d\n"
        "key_AB_Check_Parity=0\n"
        "Connect_Time_Out=5000\n"
        "Disconnect_Time_Out=1000\n"
        "MAC_Mode=%d\n"
        "key_AB=%s\n"
        "isServer=%d\n"
        "applicationType=0x10\n"
        "Local_applicationType=0x10\n"
        "ALE_CLASS_D_CONNECTIONS=1\n"
        /* 1 selects ALE Class D, which makes the stack send service class
         * 0x03 in AU1, as the real device does. */
        "ALE_Class=1\n"
        /* Send queue in ALE packets. The reference default of 20 is smaller
         * than one cycle of a bulk application write, and a full queue drops
         * messages while still advancing the ALE SN. 1024 leaves room for a
         * 1 MB burst to wait for the TCP task. */
        "ALE_Channel_Send_MQ_Size=1024\n"
        /* Receive buffer in ALE packets. The reference default of 8 is far too
         * small for a burst of full-size DTs: its TCP-to-CFM hand-over
         * truncates a chunk that does not fit, so a fast sender corrupts the
         * stream. 1024 packets (~1.4 MB) absorbs any burst a loopback tunnel
         * produces between two Rx_Process cycles. */
        "ALE_Channel_Receive_Buf_Size=1024\n"
        "ALE_Mode=1\n"
        "ALE_DT5_Mode=0\n"
        "ALEPKT_version=0\n"
        "N_channel_index=0\n"
        "RB_Net_Type=0\n"
        "max_userdat_comm_cycle=100\n"
        "max_userdat_per_comm_cycle=100\n"
        "LOCAL_IP_0=127.0.0.1\n"
        "LOCAL_PORT_0=%d\n"
        "REMOTE_IP_0=127.0.0.1\n"
        "REMOTE_PORT_0=%d\n"
        "ALE_Connect_Timeout=5000\n"
        "ALE_Send_Timeout=1000\n"
        "ALE_Recv_Timeout=1000\n"
        "ALE_Delay_Before_Reconnect=500\n"
        "Keep_Idle=0\n"
        "Keep_Interval=0\n"
        "Keep_Count=0\n"
        "server_restart_cycle=0\n"
        "enable_sock_buf_option=0\n"
        "\n"
        "[TASK_0]\n"
        /* The TCP task thread sends at most one MTU per loop iteration and then
         * sleeps this long. The reference guidance is
         * APPLICATION_CYCLE_DURATION/max_userdat_per_comm_cycle (0.5 ms), but
         * on Windows Sleep(1) is rounded up to the 15.6 ms timer tick, which
         * caps the stack at ~90 KB/s. Use Sleep(0): the thread yields the rest
         * of its slice instead of waiting for a timer, so the queue drains at
         * loop speed. */
        "sleep_Time=0\n"
        "stack_size=0\n"
        "priority=0\n"
        "pkt_send_interval=10\n"
        "connection_Nums=1\n"
        "connection_index_0=0\n",
        localFull,
        localIdType,
        localFull,
        localIdType,
        remoteFull,
        remoteIdType,
        isServer ? 1 : 0,
        g_saf,
        keyIni,
        isServer ? 1 : 0,
        isServer ? port : 0,       /* server listens here */
        isServer ? 0 : port);      /* client connects here; server matches by IP */

    if (g_verbose)
    {
        fprintf(stderr, "[peer] config:\n%s\n", ini);
    }

    GM_RSSP2_Log_Usr_Callback_Init(log_reason);
    GM_RSSP2_SetLogLevel(g_verbose ? 0xFFFFFFFFU : 1U);

    if (GM_RSSP2_TRUE != GM_RSSP2_API_InitMem(g_memPool, &memLen))
    {
        fprintf(stderr, "[peer] API_InitMem failed\n");
        return 1;
    }

    if (GM_RSSP2_TRUE != GM_RSSP2_API_Init(ini, FileType_Ini, GM_RSSP2_FALSE, GM_RSSP2_FALSE, NULL))
    {
        fprintf(stderr, "[peer] API_Init failed\n");
        return 1;
    }

    /* The library measures timeouts in VSN ticks (JUDGE_TIMEOUT_USING_VSN).
     * VSN0 advances once per Rx_Process call, so one tick is this loop's
     * period. Without this the cycle duration stays 0 and every timeout test
     * reports "expired", which tears the connection down immediately. */
#ifdef JUDGE_TIMEOUT_USING_VSN
    GM_RSSP2_API_Set_VSN_Cycle_Duration(10U, Protocol_Type_RSSP2);
    GM_RSSP2_API_Set_VSN_Cycle_Duration(10U, Protocol_Type_Public037);
#endif

    fprintf(stderr, "[peer] init ok role=%s saf=%d local=%08X remote=%08X port=%d mem=%u\n",
            isServer ? "server" : "client", g_saf, localFull, remoteFull, port,
            (unsigned)GM_RSSP2_API_GetUsedMemSize());

    if (!isServer)
    {
        if (GM_RSSP2_TRUE != GM_RSSP2_API_Open_Connect_ByRemID(remoteFull))
        {
            fprintf(stderr, "[peer] Open_Connect_ByRemID failed\n");
            return 1;
        }
        fprintf(stderr, "[peer] connect requested\n");
    }

#ifdef WIN32
    startMs = (int64_t)GetTickCount64();
#else
    {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        startMs = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    }
#endif

    g_macLen = (g_saf == 1) ? 8 : 16;

    for (;;)
    {
        int64_t nowMs;
        int receivedAny = 0;

        GM_RSSP2_Rx_Process();
        GM_RSSP2_Tx_Process();
        cfm_tcp_state_sync();
        inter_data_pump();

        for (;;)
        {
            uint8_t buf[2048];
            uint16_t len = (uint16_t)sizeof(buf);
            int32_t remain = 0;

            if (GM_RSSP2_TRUE != GM_RSSP2_API_RcvData(buf, &len, &remain))
            {
                break;
            }
            if (len == 0)
            {
                continue;
            }

            if (len >= 2 && buf[1] == INTERFACE_DAT_TYPE_DAT)
            {
                uint32_t id = ((uint32_t)buf[2] << 24) | ((uint32_t)buf[3] << 16) |
                              ((uint32_t)buf[4] << 8) | (uint32_t)buf[5];
                uint32_t sn = ((uint32_t)buf[6] << 24) | ((uint32_t)buf[7] << 16) |
                              ((uint32_t)buf[8] << 8) | (uint32_t)buf[9];
                int payload = (int)len - 10 - g_macLen;

                if (!g_forceConnected)
                {
                    g_forceConnected = 1;
                    fprintf(stderr, "[peer] CONNECTED (first data from %08X)\n", id);
                }
                if (payload > 0)
                {
                    if (g_recvFile)
                    {
                        fwrite(buf + 10, 1, (size_t)payload, g_recvFile);
                        fflush(g_recvFile);
                    }
                    g_recvTotal += (unsigned long long)payload;
                    receivedAny = 1;
                    if (g_echo)
                    {
                        echo_append(buf + 10, (size_t)payload);
                    }
                    if (g_verbose)
                    {
                        fprintf(stderr, "[peer] RECV id=%08X sn=%u len=%d total=%llu\n",
                                id, sn, payload, g_recvTotal);
                    }
                }
            }
            else if (len >= 2 && buf[1] == INTERFACE_DAT_TYPE_DISCONNECT_REASON)
            {
                fprintf(stderr, "[peer] DISCONNECT reason=%u sub=%u\n",
                        len >= 7 ? buf[6] : 0, len >= 8 ? buf[7] : 0);
                g_forceConnected = 0;
                greeted = 0;
                sendOff = 0;
                greetOff = 0;
            }
            else if (len >= 2 && buf[1] == INTERFACE_DAT_TYPE_COM_STATE)
            {
                if (g_verbose)
                {
                    unsigned k;
                    fprintf(stderr, "[peer] STATE len=%u hex=", (unsigned)len);
                    for (k = 0; k < len && k < 40; k++) fprintf(stderr, "%02X", buf[k]);
                    fprintf(stderr, "\n");
                }
            }
        }
        (void)receivedAny;

        if (g_echo)
        {
            echo_flush(remoteFull);
        }

        /* Push greeting/text payload once a DT can be queued. SndData returns
         * TRUE only on the server when the secure connection is established;
         * on the client it also returns TRUE while merely requesting connect,
         * so client connection progress is tracked separately by callbacks. */
        if (greetText && !greeted && greetLen > 0 && secure_connected())
        {
            size_t chunk = greetLen - greetOff;
            if (chunk > MAX_USER_DATA) chunk = MAX_USER_DATA;
            if (snd_data(remoteFull, (const uint8_t*)(greetText + greetOff), chunk))
            {
                greetOff += chunk;
                g_sendTotal += chunk;
                if (greetOff >= greetLen)
                {
                    greeted = 1;
                }
                if (!g_forceConnected)
                {
                    g_forceConnected = 1;
                    fprintf(stderr, "[peer] CONNECTED (greeting queued)\n");
                }
                if (g_verbose)
                {
                    fprintf(stderr, "[peer] SENT greet chunk=%zu total=%llu\n",
                            chunk, g_sendTotal);
                }
            }
        }

        if (sendBuf && sendOff < sendLen && secure_connected())
        {
            static int sendBurst = 0;
            int burst;
            if (sendBurst == 0)
            {
                const char* e = getenv("PEER_SEND_BURST");
                sendBurst = e ? atoi(e) : 8;
                if (sendBurst < 1) sendBurst = 1;
                fprintf(stderr, "[peer] send burst=%d\n", sendBurst);
            }
            /* SndData returning TRUE only means the message was accepted into
             * the SFM queue; the CFM send queue holds 20 packets, so a larger
             * burst silently loses packets and advances the ALE SN past the
             * gap. Keep the burst small enough for the stack to drain each
             * 10 ms cycle. */
            for (burst = 0; burst < sendBurst && sendOff < sendLen; burst++)
            {
                size_t chunk = sendLen - sendOff;
                if (chunk > MAX_USER_DATA) chunk = MAX_USER_DATA;
                if (!snd_data(remoteFull, sendBuf + sendOff, chunk))
                {
                    break;
                }
                sendOff += chunk;
                g_sendTotal += chunk;
                if (!g_forceConnected)
                {
                    g_forceConnected = 1;
                    fprintf(stderr, "[peer] CONNECTED (data queued)\n");
                }
            }
            if (g_verbose || sendOff == sendLen)
            {
                fprintf(stderr, "[peer] SENT total_out=%llu/%zu elapsed_ms=%lld\n",
                        g_sendTotal, sendLen, (long long)(now_ms() - startMs));
            }
        }

#ifdef WIN32
        nowMs = (int64_t)GetTickCount64();
#else
        {
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            nowMs = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
        }
#endif
        if (nowMs - lastReportMs >= 1000)
        {
            lastReportMs = nowMs;
            fprintf(stderr, "[peer] alive t=%llds in=%llu out=%llu off=%zu/%zu connected=%d\n",
                    (long long)((nowMs - startMs) / 1000), g_recvTotal, g_sendTotal,
                    sendOff, sendLen, g_forceConnected);
            if (g_verbose)
            {
                dump_tcp_layer();
            }
        }

        if (diAfter > 0 && !diSent && (nowMs - startMs) >= (int64_t)diAfter * 1000)
        {
            RSSP2_Object_struct* o = GM_RSSP2_Get_Object();
            diSent = 1;
            if (o && o->SFM_Cnction_Nodes)
            {
                int k;
                for (k = 0; k < 8; k++)
                {
                    RSSP2_SFM_Connection_struct* s = o->SFM_Cnction_Nodes + k;
                    if (s->pNodeCnf && s->MASL_State == Layer_State_Connected)
                    {
                        /* discmd 0x55: send DI and keep the socket open */
                        GM_RSSP2_MASL_Impt_Disconnect_Request_From_User(s, 0x55U, 0U, 0U);
                        fprintf(stderr, "[peer] deliberate DI sent (node %d)\n", k);
                        break;
                    }
                }
            }
        }

        if (duration > 0 && (nowMs - startMs) >= (int64_t)duration * 1000)
        {
            break;
        }

        SLEEP_MS(10);
    }

    fprintf(stderr, "[peer] done in=%llu out=%llu\n", g_recvTotal, g_sendTotal);

    if (g_recvFile) fclose(g_recvFile);
    free(sendBuf);
    return 0;
}
