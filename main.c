/*
 * socketdaemon/main.c
 *
 * Unix Domain Socket daemon for Enigma2 / OpenATV.
 * Listens on /var/run/daemon.socket (AF_UNIX SOCK_STREAM).
 *
 * Protocol (null-terminated strings):
 *   Client sends:  "<COMMAND>[,<data>]\0"
 *   Daemon replies: "RC:<exitcode>"  (0 = success, 127 = unknown command)
 *
 * Supported commands:
 *   RESTART,<service>         → /etc/init.d/<service> restart
 *   START,<service>           → /etc/init.d/<service> start
 *   STOP,<service>            → /etc/init.d/<service> stop
 *   SWITCH_SOFTCAM,<name>     → stop + re-link + start softcam
 *   SWITCH_CARDSERVER,<name>  → stop + re-link + start cardserver
 *   NETRESTART                → netrestarter restart all
 *   NETRESTART,<iface>        → netrestarter restart <iface>
 *                               (iface: eth0, wlan0, wlan1, …)
 *   PING,<iface>,<host>       → one ICMP echo sent through <iface>, 2s timeout
 *                               (exitcode 0 = reply received, 1 = no reply)
 *   RESOLVE,<host>            → resolve <host> via getaddrinfo (AF_INET)
 *                               (exitcode 0 = resolved, 1 = failed)
 *   NETSCAN,<cidr>,<port>[,<port>...]
 *                             → active TCP connect-scan of <cidr> against the
 *                               given ports, writes /var/run/netscan. Up to a
 *                               /20 every address is scanned, in larger
 *                               networks the /20 around the given address plus
 *                               the hosts in the ARP table
 *                               (exitcode 0 = scan completed, 1 = bad params).
 *                               Blocks the caller for the scan's duration
 *                               (bounded, see NETSCAN block below) - same
 *                               per-request thread as PING and RESOLVE, so
 *                               other clients are not held up.
 *
 * In addition to on-demand NETSCAN, the daemon runs its own unattended
 * discovery scan once at startup (SMB/NFS ports 445+2049 against the
 * default-route interface's subnet), after waiting for that interface to
 * have a usable IPv4 address - see nm_run_autoscan().
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/icmp6.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_addr.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/filter.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <stdarg.h>
#include <signal.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <poll.h>

#define CMD_SOCKET_NAME "/var/run/daemon.socket"
#define CMD_START "START"
#define CMD_STOP "STOP"
#define CMD_RESTART "RESTART"
#define CMD_SWITCH_CAM "SWITCH_SOFTCAM"
#define CMD_SWITCH_CARDSERVER "SWITCH_CARDSERVER"
#define CMD_NETRESTART "NETRESTART"
#define NETRESTARTER_SH      "/etc/init.d/netrestarter"
#define NET_SOCKET_NAME          "/var/run/daemon_net.socket"
#define NETLINK_KOBJECT_UEVENT   15

#define CMD_IFUP "IFUP"
#define CMD_IFDOWN "IFDOWN"
#define CMD_WLANUP "WLANUP"
#define CMD_WLANDOWN "WLANDOWN"
#define WLANACTIVATOR_SH "/etc/init.d/wlanactivator"
#define CMD_PING "PING"
#define CMD_RESOLVE "RESOLVE"
#define CMD_NETSCAN "NETSCAN"

/* network monitor */
#define NETINFO_PATH      "/var/run/netinfo"
#define NETINFO_TMP       "/var/run/netinfo.tmp"

/* Safety fallback interval – only fires if kernel emits no events (e.g.
 * DHCP renewal on kernel 3.14 does not generate RTMGRP_IPV4_IFADDR).
 * select() is blocking, so this costs zero CPU while waiting. */
#define POLL_INTERVAL_SEC 120

/* Right after boot the interfaces are brought up one after another, which
 * makes the kernel report short-lived carrier changes (admin up, no carrier
 * yet / flapping PHY). For this long after the netmon thread started the
 * LINK event line is not sent to the client; /var/run/netinfo and UPDATE are
 * still written/sent so the client's state stays correct. */
#define LINK_MUTE_SEC 60
#define NETMON_BUF_SIZE   8192

/*
 * Minimal wireless ioctl definitions – avoids linux/wireless.h header
 * conflicts with net/if.h on older glibc/kernel header combinations.
 */
#ifndef SIOCGIWNAME
#define SIOCGIWNAME  0x8B01
#endif
#ifndef SIOCGIWFREQ
#define SIOCGIWFREQ  0x8B05
#endif
#ifndef SIOCGIWSTATS
#define SIOCGIWSTATS 0x8B0F
#endif
#ifndef SIOCGIWAP
#define SIOCGIWAP    0x8B15
#endif
#ifndef SIOCGIWESSID
#define SIOCGIWESSID 0x8B1B
#endif
#ifndef SIOCGIWRATE
#define SIOCGIWRATE  0x8B21
#endif
#define NM_IW_ESSID_MAX  32
#define NM_IW_QUAL_DBM   0x08

struct nm_iw_quality { uint8_t qual, level, noise, updated; };
/* Same layout as struct iw_statistics: the kernel always writes the counters
 * behind the quality back, a shorter buffer makes the ioctl useless. */
struct nm_iw_stats   {
	uint16_t status;
	struct nm_iw_quality qual;
	struct { uint32_t nwid, code, fragment, retries, misc; } discard;
	struct { uint32_t beacon; } miss;
};
struct nm_iw_point   { void *pointer; uint16_t length, flags; };
union  nm_iwreq_data {
	char name[IFNAMSIZ];
	struct nm_iw_point essid;
	struct { void *pointer; uint16_t length, flags; } data;
	struct { uint16_t sa_family; uint8_t sa_data[14]; } ap_addr; /* SIOCGIWAP  */
	struct { int32_t m; int16_t e; uint8_t i; uint8_t flags; } freq; /* SIOCGIWFREQ */
	struct { int32_t value; uint8_t fixed; uint8_t disabled; uint16_t flags; } param; /* SIOCGIWRATE */
};
struct nm_iwreq      { char iw_ifname[IFNAMSIZ]; union nm_iwreq_data u; };

/*
 * Minimal Generic Netlink / nl80211 definitions – hand-rolled like the
 * wireless-extension ioctls above, to avoid depending on linux/nl80211.h
 * and linux/genetlink.h, which aren't guaranteed present/consistent across
 * the many cross-compilation kernel header sets this daemon is built with.
 */
#define NM_NETLINK_GENERIC          16
#define NM_GENL_ID_CTRL             0x10
#define NM_CTRL_CMD_GETFAMILY       3
#define NM_CTRL_ATTR_FAMILY_ID      1
#define NM_CTRL_ATTR_FAMILY_NAME    2
#define NM_NL80211_CMD_GET_STATION      17
#define NM_NL80211_CMD_GET_SCAN         32
#define NM_NL80211_ATTR_IFINDEX         3
#define NM_NL80211_ATTR_MAC             6
#define NM_NL80211_ATTR_STA_INFO        21
#define NM_NL80211_ATTR_BSS             47
#define NM_NL80211_BSS_BSSID            1
#define NM_NL80211_BSS_FREQUENCY        2
#define NM_NL80211_BSS_IES              6
#define NM_NL80211_BSS_STATUS           9
#define NM_NL80211_BSS_ASSOCIATED       1
#define NM_NL80211_STA_INFO_SIGNAL      7
#define NM_NL80211_STA_INFO_TX_BITRATE  8
#define NM_NL80211_RATE_INFO_BITRATE    1
#define NM_NL80211_RATE_INFO_BITRATE32  5

struct nm_genlmsghdr { uint8_t cmd, version; uint16_t reserved; };

static int verbose = 0;
static volatile sig_atomic_t running = 1;
static pthread_t g_monitor_tid;
static int g_stop_pipe[2] = {-1, -1};

/* Serializes access to the netscan machinery's static buffers
 * (see NETSCAN block below) between two independent callers that
 * run on different threads: CMD_NETSCAN (processMessage(), on a probe
 * thread) and nm_run_autoscan() (on its own thread, spawned once by
 * monitor_thread() at startup). */
static pthread_mutex_t g_netscan_mutex = PTHREAD_MUTEX_INITIALIZER;

int processMessage(char *inData);
static void *monitor_thread(void *arg);
static void *nm_autoscan_thread(void *arg);

static FILE *log_stream;

static void handle_signal(int sig)
{
	(void)sig;
	running = 0;
	/* wake monitor thread out of select() immediately */
	if (g_stop_pipe[1] >= 0) {
		char b = 0;
		(void)write(g_stop_pipe[1], &b, 1);
	}
}

void LOG(const char *format, ...)
{
	char buf[2048];
	char timebuf[50];
	va_list other_args;
	time_t t;
	struct tm *tm;
	va_start(other_args, format);
	vsnprintf(buf, sizeof(buf), format, other_args);
	va_end(other_args);

	time(&t);
	tm = gmtime(&t);

	if (tm)
	{
		strftime(timebuf, sizeof(timebuf), "%Y-%m-%dT%H:%M:%SZ", tm);
		fprintf(log_stream, "[%s] %s", timebuf, buf);
	}
	else
	{
		fprintf(log_stream, "%s", buf);
	}
	fflush(log_stream);
}


/* ============================================================
 * Network monitor helpers
 * ============================================================ */

/* VPN tunnels (WireGuard, OpenVPN tun/tap, PPP) show up as regular
 * point-to-point interfaces in /proc/net/dev; tell them apart from
 * physical links via IFF_POINTOPOINT plus the usual name prefixes. */
static int nm_is_vpn(short flags, const char *iface)
{
	if (flags & IFF_POINTOPOINT)
		return 1;
	return !strncmp(iface, "wg", 2) || !strncmp(iface, "tun", 3) ||
	       !strncmp(iface, "tap", 3) || !strncmp(iface, "ppp", 3) ||
	       !strncmp(iface, "zt", 2);
}

enum nm_wifi_api { NM_WIFI_NONE, NM_WIFI_WEXT, NM_WIFI_CFG80211 };

static enum nm_wifi_api nm_is_wireless(int sock, const char *iface)
{
	struct nm_iwreq wrq;
	memset(&wrq, 0, sizeof(wrq));
	strncpy(wrq.iw_ifname, iface, IFNAMSIZ - 1);
	if (ioctl(sock, SIOCGIWNAME, &wrq) >= 0)
		return NM_WIFI_WEXT;
	char path[sizeof("/sys/class/net//phy80211") + IFNAMSIZ];
	snprintf(path, sizeof(path), "/sys/class/net/%.*s/phy80211", IFNAMSIZ - 1, iface);
	return access(path, F_OK) == 0 ? NM_WIFI_CFG80211 : NM_WIFI_NONE;
}

static int nm_get_link(int sock, const char *iface)
{
	struct ifreq ifr;
	struct ethtool_value ev;
	memset(&ifr, 0, sizeof(ifr));
	memset(&ev,  0, sizeof(ev));
	strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
	ev.cmd = ETHTOOL_GLINK;
	ifr.ifr_data = (void *)&ev;
	if (ioctl(sock, SIOCETHTOOL, &ifr) < 0)
		return -1;
	return (int)ev.data;
}

static const char *nm_port_str(uint8_t port)
{
	switch (port) {
	case 0x00: return "TP";
	case 0x01: return "AUI";
	case 0x02: return "MII";
	case 0x03: return "FIBRE";
	case 0x04: return "BNC";
	case 0x05: return "DA";
	default:   return NULL;
	}
}

static void nm_get_eth_info(int sock, const char *iface,
                            int *speed, int *duplex,
                            int *port, int *xcvr, int *autoneg,
                            uint32_t *supported)
{
	struct ifreq ifr;
	struct ethtool_cmd ecmd;
	*speed     = -1;
	*duplex    = -1;
	*port      = -1;
	*xcvr      = -1;
	*autoneg   = -1;
	*supported = 0;
	memset(&ifr,  0, sizeof(ifr));
	memset(&ecmd, 0, sizeof(ecmd));
	strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
	ecmd.cmd = ETHTOOL_GSET;
	ifr.ifr_data = (void *)&ecmd;
	if (ioctl(sock, SIOCETHTOOL, &ifr) < 0)
		return;
	*speed     = (int)ethtool_cmd_speed(&ecmd);
	*duplex    = (int)ecmd.duplex;      /* 0=half, 1=full */
	*port      = (int)ecmd.port;
	*xcvr      = (int)ecmd.transceiver;
	*autoneg   = (int)ecmd.autoneg;     /* 0=off, 1=on */
	*supported = ecmd.supported;        /* SUPPORTED_* bitmask */
}

static void nm_get_wlan_ssid(int sock, const char *iface, char *out, size_t outsz)
{
	struct nm_iwreq wrq;
	out[0] = '\0';
	memset(&wrq, 0, sizeof(wrq));
	strncpy(wrq.iw_ifname, iface, IFNAMSIZ - 1);
	wrq.u.essid.pointer = out;
	wrq.u.essid.length  = (uint16_t)(outsz - 1);
	wrq.u.essid.flags   = 0;
	if (ioctl(sock, SIOCGIWESSID, &wrq) >= 0) {
		size_t len = wrq.u.essid.length < outsz - 1 ? wrq.u.essid.length : outsz - 1;
		out[len] = '\0';
	} else {
		out[0] = '\0';
	}
}

static int nm_get_wlan_signal(int sock, const char *iface)
{
	struct nm_iwreq wrq;
	struct nm_iw_stats stats;
	memset(&wrq,   0, sizeof(wrq));
	memset(&stats, 0, sizeof(stats));
	strncpy(wrq.iw_ifname, iface, IFNAMSIZ - 1);
	wrq.u.data.pointer = &stats;
	wrq.u.data.length  = sizeof(stats);
	wrq.u.data.flags   = 1;
	if (ioctl(sock, SIOCGIWSTATS, &wrq) < 0)
		return 0;
	if (stats.qual.updated & NM_IW_QUAL_DBM)
		return (int)(int8_t)stats.qual.level;
	/* raw hardware value: >63 is typically unsigned dBm offset */
	return stats.qual.level > 63 ? (int)stats.qual.level - 256 : (int)stats.qual.level;
}

/* BSSID (AP MAC) via SIOCGIWAP; returns 1 on success */
static int nm_get_wlan_bssid(int sock, const char *iface, char *out, size_t outsz)
{
	struct nm_iwreq wrq;
	memset(&wrq, 0, sizeof(wrq));
	strncpy(wrq.iw_ifname, iface, IFNAMSIZ - 1);
	if (ioctl(sock, SIOCGIWAP, &wrq) < 0)
		return 0;
	const uint8_t *b = wrq.u.ap_addr.sa_data;
	/* all-zero or ff:ff:ff:ff:ff:ff = not associated */
	int allzero = 1, allff = 1;
	for (int i = 0; i < 6; i++) {
		if (b[i] != 0x00) allzero = 0;
		if (b[i] != 0xff) allff   = 0;
	}
	if (allzero || allff)
		return 0;
	snprintf(out, outsz, "%02x:%02x:%02x:%02x:%02x:%02x",
	         b[0], b[1], b[2], b[3], b[4], b[5]);
	return 1;
}

/* Last answer per interface, so an unchanged association costs no round trip */
static struct {
	char iface[IFNAMSIZ];
	char bssid[18];
	char ssid[NM_IW_ESSID_MAX + 1];
	char keyMgmt[64];
	char pairwise[64];
	int used;
} g_wpaCache[8];

/* What the association settled on, from one STATUS; empty without wpa_supplicant */
static void nm_get_wpa_status(const char *iface, char *keyMgmt, size_t keyMgmtSize, char *pairwise, size_t pairwiseSize)
{
	keyMgmt[0] = '\0';
	pairwise[0] = '\0';

	struct sockaddr_un dst;
	memset(&dst, 0, sizeof(dst));
	dst.sun_family = AF_UNIX;
	snprintf(dst.sun_path, sizeof(dst.sun_path), "/var/run/wpa_supplicant/%s", iface);

	int sock = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (sock < 0)
		return;

	struct sockaddr_un own;
	memset(&own, 0, sizeof(own));
	own.sun_family = AF_UNIX;
	snprintf(own.sun_path, sizeof(own.sun_path), "/tmp/socketdaemon-wpa-%d-%lu-%s",
	         (int)getpid(), (unsigned long)pthread_self(), iface);
	unlink(own.sun_path);
	if (bind(sock, (struct sockaddr *)&own, sizeof(own)) == 0 &&
	    connect(sock, (struct sockaddr *)&dst, sizeof(dst)) == 0) {
		struct timeval tv = { 0, 300000 };
		setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
		char reply[2048];
		ssize_t n;
		if (send(sock, "STATUS", 6, 0) == 6 && (n = recv(sock, reply, sizeof(reply) - 1, 0)) > 0) {
			reply[n] = '\0';
			for (char *line = reply; line && *line; ) {
				char *nl = strchr(line, '\n');
				if (nl)
					*nl = '\0';
				if (strncmp(line, "key_mgmt=", 9) == 0)
					snprintf(keyMgmt, keyMgmtSize, "%s", line + 9);
				else if (strncmp(line, "pairwise_cipher=", 16) == 0)
					snprintf(pairwise, pairwiseSize, "%s", line + 16);
				line = nl ? nl + 1 : NULL;
			}
		}
	}
	close(sock);
	unlink(own.sun_path);
}

/* Entries untouched during a round belong to interfaces that are gone or idle */
static void nm_wpa_cache_round(int start)
{
	for (size_t i = 0; i < sizeof(g_wpaCache) / sizeof(g_wpaCache[0]); i++) {
		if (start)
			g_wpaCache[i].used = 0;
		else if (!g_wpaCache[i].used)
			memset(&g_wpaCache[i], 0, sizeof(g_wpaCache[i]));
	}
}

/* Asks wpa_supplicant only when the association changed, cached answer otherwise */
static void nm_get_wpa_status_cached(const char *iface, const char *bssid, const char *ssid,
                                     char *keyMgmt, size_t keyMgmtSize, char *pairwise, size_t pairwiseSize)
{
	size_t slot = 0;
	while (slot < sizeof(g_wpaCache) / sizeof(g_wpaCache[0]) && g_wpaCache[slot].iface[0] &&
	       strcmp(g_wpaCache[slot].iface, iface) != 0)
		slot++;
	if (slot >= sizeof(g_wpaCache) / sizeof(g_wpaCache[0])) {  /* More interfaces than slots, ask every time. */
		nm_get_wpa_status(iface, keyMgmt, keyMgmtSize, pairwise, pairwiseSize);
		return;
	}

	g_wpaCache[slot].used = 1;
	if (g_wpaCache[slot].iface[0] && strcmp(g_wpaCache[slot].bssid, bssid) == 0 &&
	    strcmp(g_wpaCache[slot].ssid, ssid) == 0) {
		snprintf(keyMgmt, keyMgmtSize, "%s", g_wpaCache[slot].keyMgmt);
		snprintf(pairwise, pairwiseSize, "%s", g_wpaCache[slot].pairwise);
		return;
	}

	nm_get_wpa_status(iface, keyMgmt, keyMgmtSize, pairwise, pairwiseSize);
	snprintf(g_wpaCache[slot].iface, sizeof(g_wpaCache[slot].iface), "%s", iface);
	snprintf(g_wpaCache[slot].bssid, sizeof(g_wpaCache[slot].bssid), "%s", bssid);
	snprintf(g_wpaCache[slot].ssid, sizeof(g_wpaCache[slot].ssid), "%s", ssid);
	snprintf(g_wpaCache[slot].keyMgmt, sizeof(g_wpaCache[slot].keyMgmt), "%s", keyMgmt);
	snprintf(g_wpaCache[slot].pairwise, sizeof(g_wpaCache[slot].pairwise), "%s", pairwise);
}

/* Frequency in MHz from a 2.4 or 5 GHz channel number; returns 0 for others */
static int nm_channel_to_freq_mhz(int channel)
{
	if (channel == 14) return 2484;
	if (channel >= 1 && channel <= 13) return 2407 + channel * 5;
	if (channel >= 32 && channel <= 177) return 5000 + channel * 5;
	return 0;
}

/* Frequency in MHz via SIOCGIWFREQ; returns 0 when not available */
static int nm_get_wlan_freq_mhz(int sock, const char *iface)
{
	struct nm_iwreq wrq;
	memset(&wrq, 0, sizeof(wrq));
	strncpy(wrq.iw_ifname, iface, IFNAMSIZ - 1);
	if (ioctl(sock, SIOCGIWFREQ, &wrq) < 0)
		return 0;
	int32_t m = wrq.u.freq.m;
	int16_t e = wrq.u.freq.e;
	if (m <= 0 || e < 0)
		return 0; /* invalid */
	/* wireless extensions allow a channel number instead, marked by e == 0 and m < 1000 */
	if (e == 0 && m < 1000)
		return nm_channel_to_freq_mhz(m);
	/* convert m * 10^e Hz → MHz */
	while (e > 6) { m *= 10; e--; }
	while (e < 6) { m /= 10; e++; }
	return (int)m;
}

/* Appends one netlink attribute (type+len+data, 4-byte aligned) to buf at
 * off; returns the new offset. Reuses struct rtattr / RTA_* macros from
 * linux/rtnetlink.h - identical binary layout to generic-netlink's nlattr. */
static size_t nm_nl_put(void *buf, size_t off, unsigned short type, const void *data, size_t len)
{
	struct rtattr *rta = (struct rtattr *)((char *)buf + off);
	rta->rta_type = type;
	rta->rta_len  = RTA_LENGTH(len);
	memcpy(RTA_DATA(rta), data, len);
	return off + RTA_ALIGN(rta->rta_len);
}

/* Resolves the nl80211 generic-netlink family id once; cached for the
 * process lifetime. Returns -1 if generic netlink / nl80211 is unavailable. */
static int nm_nl80211_family_id(void)
{
	static int cached = -1;
	if (cached >= 0)
		return cached;

	int sock = socket(AF_NETLINK, SOCK_RAW, NM_NETLINK_GENERIC);
	if (sock < 0)
		return cached;

	uint8_t txbuf[64];
	memset(txbuf, 0, sizeof(txbuf));
	struct nlmsghdr *nlh = (struct nlmsghdr *)txbuf;
	struct nm_genlmsghdr *genl = (struct nm_genlmsghdr *)NLMSG_DATA(nlh);
	genl->cmd = NM_CTRL_CMD_GETFAMILY;
	size_t off = NLMSG_ALIGN(sizeof(*nlh)) + sizeof(*genl);
	off = nm_nl_put(txbuf, off, NM_CTRL_ATTR_FAMILY_NAME, "nl80211", 8);

	nlh->nlmsg_len   = (uint32_t)off;
	nlh->nlmsg_type  = NM_GENL_ID_CTRL;
	nlh->nlmsg_flags = NLM_F_REQUEST;
	nlh->nlmsg_seq   = 1;

	if (send(sock, txbuf, off, 0) < 0) {
		close(sock);
		return cached;
	}

	/* nl80211's CTRL_ATTR_OPS list alone runs into several KB on modern
	 * kernels; a too-small buffer here silently truncates the reply and
	 * makes NLMSG_OK() reject it (nlmsg_len then exceeds the bytes we
	 * actually received), so family resolution always failed. */
	uint8_t rxbuf[8192];
	ssize_t len = recv(sock, rxbuf, sizeof(rxbuf), 0);
	close(sock);
	if (len < (ssize_t)sizeof(struct nlmsghdr))
		return cached;

	struct nlmsghdr *rnlh = (struct nlmsghdr *)rxbuf;
	if (!NLMSG_OK(rnlh, (size_t)len) || rnlh->nlmsg_type == NLMSG_ERROR)
		return cached;

	struct rtattr *rta = (struct rtattr *)((char *)NLMSG_DATA(rnlh) + sizeof(struct nm_genlmsghdr));
	int rtl = (int)(rnlh->nlmsg_len - NLMSG_ALIGN(sizeof(*rnlh)) - sizeof(struct nm_genlmsghdr));
	for (; RTA_OK(rta, rtl); rta = RTA_NEXT(rta, rtl)) {
		if (rta->rta_type == NM_CTRL_ATTR_FAMILY_ID) {
			cached = *(uint16_t *)RTA_DATA(rta);
			break;
		}
	}
	return cached;
}

/* Only the BSS marked associated by cfg80211 represents the current link.
 * Its information elements carry the SSID as bytes, including for non-ASCII names. */
static int nm_read_associated_bss(const struct rtattr *bss, char *ssid, char *bssid, int *freq)
{
	const uint8_t *mac = NULL, *ies = NULL;
	int ies_len = 0, mhz = 0, associated = 0;
	int len = RTA_PAYLOAD(bss);
	struct rtattr *attr = RTA_DATA(bss);
	for (; RTA_OK(attr, len); attr = RTA_NEXT(attr, len)) {
		switch (attr->rta_type) {
		case NM_NL80211_BSS_STATUS:
			associated = RTA_PAYLOAD(attr) == 4 && *(uint32_t *)RTA_DATA(attr) == NM_NL80211_BSS_ASSOCIATED;
			break;
		case NM_NL80211_BSS_BSSID:
			if (RTA_PAYLOAD(attr) == 6)
				mac = RTA_DATA(attr);
			break;
		case NM_NL80211_BSS_FREQUENCY:
			if (RTA_PAYLOAD(attr) == 4)
				mhz = *(uint32_t *)RTA_DATA(attr);
			break;
		case NM_NL80211_BSS_IES:
			ies = RTA_DATA(attr);
			ies_len = RTA_PAYLOAD(attr);
			break;
		}
	}
	if (!associated || !mac)
		return 0;
	snprintf(bssid, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
	         mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
	*freq = mhz;
	while (ies_len >= 2 && ies[1] <= ies_len - 2) {
		if (ies[0] == 0 && ies[1] <= NM_IW_ESSID_MAX) {
			memcpy(ssid, ies + 2, ies[1]);
			ssid[ies[1]] = '\0';
			break;
		}
		ies_len -= 2 + ies[1];
		ies += 2 + ies[1];
	}
	return 1;
}

/* Read the kernel's existing BSS list, without starting a radio scan. */
static int nm_get_association(const char *iface, char *ssid, char *bssid, int *freq)
{
	int family = nm_nl80211_family_id();
	uint32_t idx = if_nametoindex(iface);
	if (family < 0 || !idx)
		return 0;
	int sock = socket(AF_NETLINK, SOCK_RAW, NM_NETLINK_GENERIC);
	if (sock < 0)
		return 0;
	struct timeval tv = { 0, 300000 };
	setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	struct {
		struct nlmsghdr hdr;
		struct nm_genlmsghdr genl;
		char attr[RTA_SPACE(sizeof(idx))];
	} request = { .hdr = { .nlmsg_type = family, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = 1 },
	              .genl = { .cmd = NM_NL80211_CMD_GET_SCAN } };
	request.hdr.nlmsg_len = nm_nl_put(&request, sizeof(request.hdr) + sizeof(request.genl),
	                                 NM_NL80211_ATTR_IFINDEX, &idx, sizeof(idx));
	int found = 0;
	if (send(sock, &request, request.hdr.nlmsg_len, 0) < 0)
		goto done;
	uint8_t buf[32768];
	ssize_t n;
	while ((n = recv(sock, buf, sizeof(buf), 0)) > 0) {
		for (struct nlmsghdr *h = (struct nlmsghdr *)buf; n >= (ssize_t)sizeof(*h) && NLMSG_OK(h, (size_t)n); h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR)
				goto done;
			if (h->nlmsg_type != family || h->nlmsg_len < NLMSG_LENGTH(sizeof(request.genl)))
				continue;
			int len = NLMSG_PAYLOAD(h, sizeof(request.genl));
			struct rtattr *a = (struct rtattr *)((char *)NLMSG_DATA(h) + sizeof(request.genl));
			for (; RTA_OK(a, len); a = RTA_NEXT(a, len)) {
				if ((a->rta_type & NLA_TYPE_MASK) == NM_NL80211_ATTR_BSS &&
				    nm_read_associated_bss(a, ssid, bssid, freq)) {
					found = 1;
					goto done;
				}
			}
		}
	}
done:
	close(sock);
	return found;
}

/* Current TX bitrate in bps via nl80211 GET_STATION; returns 0 when
 * unavailable. Used as a fallback for SIOCGIWRATE (see below), which some
 * 802.11n USB dongles (e.g. rt2800usb / RT2870-RT3070) get stuck reporting
 * a stale legacy OFDM floor rate once running at real HT rates. */
static int nm_get_wlan_bitrate_nl80211(const char *iface, const uint8_t mac[6], int *signal)
{
	int family = nm_nl80211_family_id();
	if (family < 0)
		return 0;

	unsigned int ifindex = if_nametoindex(iface);
	if (!ifindex)
		return 0;

	int sock = socket(AF_NETLINK, SOCK_RAW, NM_NETLINK_GENERIC);
	if (sock < 0)
		return 0;

	uint8_t txbuf[128];
	memset(txbuf, 0, sizeof(txbuf));
	struct nlmsghdr *nlh = (struct nlmsghdr *)txbuf;
	struct nm_genlmsghdr *genl = (struct nm_genlmsghdr *)NLMSG_DATA(nlh);
	genl->cmd = NM_NL80211_CMD_GET_STATION;
	size_t off = NLMSG_ALIGN(sizeof(*nlh)) + sizeof(*genl);
	uint32_t ifidx32 = ifindex;
	off = nm_nl_put(txbuf, off, NM_NL80211_ATTR_IFINDEX, &ifidx32, sizeof(ifidx32));
	off = nm_nl_put(txbuf, off, NM_NL80211_ATTR_MAC, mac, 6);

	nlh->nlmsg_len   = (uint32_t)off;
	nlh->nlmsg_type  = (uint16_t)family;
	nlh->nlmsg_flags = NLM_F_REQUEST;
	nlh->nlmsg_seq   = 1;

	if (send(sock, txbuf, off, 0) < 0) {
		close(sock);
		return 0;
	}

	uint8_t rxbuf[2048];
	ssize_t len = recv(sock, rxbuf, sizeof(rxbuf), 0);
	close(sock);
	if (len < (ssize_t)sizeof(struct nlmsghdr))
		return 0;

	struct nlmsghdr *rnlh = (struct nlmsghdr *)rxbuf;
	if (!NLMSG_OK(rnlh, (size_t)len) || rnlh->nlmsg_type == NLMSG_ERROR)
		return 0;

	struct rtattr *rta = (struct rtattr *)((char *)NLMSG_DATA(rnlh) + sizeof(struct nm_genlmsghdr));
	int rtl = (int)(rnlh->nlmsg_len - NLMSG_ALIGN(sizeof(*rnlh)) - sizeof(struct nm_genlmsghdr));
	int bps = 0;
	for (; RTA_OK(rta, rtl); rta = RTA_NEXT(rta, rtl)) {
		if ((rta->rta_type & NLA_TYPE_MASK) != NM_NL80211_ATTR_STA_INFO)
			continue;
		struct rtattr *sinfo = (struct rtattr *)RTA_DATA(rta);
		int sinfo_len = (int)RTA_PAYLOAD(rta);
		for (; RTA_OK(sinfo, sinfo_len); sinfo = RTA_NEXT(sinfo, sinfo_len)) {
			if (signal && sinfo->rta_type == NM_NL80211_STA_INFO_SIGNAL && RTA_PAYLOAD(sinfo) == 1)
				*signal = *(int8_t *)RTA_DATA(sinfo);
			if ((sinfo->rta_type & NLA_TYPE_MASK) != NM_NL80211_STA_INFO_TX_BITRATE)
				continue;
			struct rtattr *rinfo = (struct rtattr *)RTA_DATA(sinfo);
			int rinfo_len = (int)RTA_PAYLOAD(sinfo);
			for (; RTA_OK(rinfo, rinfo_len); rinfo = RTA_NEXT(rinfo, rinfo_len)) {
				/* both units are 100 kbit/s */
				if (rinfo->rta_type == NM_NL80211_RATE_INFO_BITRATE32)
					bps = (int)(*(uint32_t *)RTA_DATA(rinfo) * 100000u);
				else if (rinfo->rta_type == NM_NL80211_RATE_INFO_BITRATE && bps == 0)
					bps = (int)(*(uint16_t *)RTA_DATA(rinfo) * 100000u);
			}
		}
	}
	return bps;
}

/* TX bitrate in bps via SIOCGIWRATE; returns 0 when not available.
 * Corrected with nl80211 GET_STATION when that reports a higher rate -
 * mac80211's WEXT compat layer can't represent HT/VHT rates and some
 * drivers just leave the field at a legacy floor instead of the real link
 * speed (see above), and that wrong value isn't reliably bounded by the
 * 802.11a/g 54 Mb/s ceiling on every driver, so nl80211 is always consulted
 * rather than only below some ioctl-value threshold. */
static int nm_get_wlan_bitrate(int sock, const char *iface, const char *bssid, int *signal)
{
	struct nm_iwreq wrq;
	memset(&wrq, 0, sizeof(wrq));
	strncpy(wrq.iw_ifname, iface, IFNAMSIZ - 1);
	int bps = 0;
	if (ioctl(sock, SIOCGIWRATE, &wrq) >= 0 && wrq.u.param.value > 0)
		bps = (int)wrq.u.param.value;

	if (*bssid) {
		uint8_t mac[6];
		if (sscanf(bssid, "%2hhx:%2hhx:%2hhx:%2hhx:%2hhx:%2hhx",
		           &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]) == 6) {
			int nl_bps = nm_get_wlan_bitrate_nl80211(iface, mac, signal);
			if (nl_bps > bps)
				bps = nl_bps;
		}
	}
	return bps;
}

/* Channel number from frequency in MHz */
static int nm_freq_to_channel(int mhz)
{
	if (mhz == 2484) return 14;
	if (mhz >= 2412 && mhz <= 2472) return (mhz - 2407) / 5;
	if (mhz >= 5180 && mhz <= 5980) return (mhz - 5000) / 5;
	if (mhz >= 5955 && mhz <= 7115) return (mhz - 5950) / 5;
	return 0;
}

/* Policy-routing table multihome setups keep per-adapter default routes in
 * (one entry per adapter, each with its own metric); see nm_scan_default_routes(). */
#define NM_MULTIHOME_RT_TABLE 201
#define NM_MAX_DEFAULT_ROUTES 16

struct nm_default_route {
	unsigned int ifindex;
	struct in_addr gw;
	unsigned int metric;
	int table;
};

/* Every interface's own default route (gateway + metric), plus which
 * interface currently owns the system's single active default gateway,
 * found via one NETLINK_ROUTE RTM_GETROUTE dump.
 *
 * Multihome setups keep one default route per interface in
 * NM_MULTIHOME_RT_TABLE, all of them present at the same time (so switching
 * is just a metric/ip-rule change) but only the one with the lowest metric
 * is actually used for outbound traffic. For a given interface, its
 * NM_MULTIHOME_RT_TABLE entry is authoritative when present; interfaces
 * without one (single-adapter, non-multihome devices) fall back to whatever
 * table their default route lives in (normally main). The winner is picked
 * the same way, but across interfaces: lowest metric among
 * NM_MULTIHOME_RT_TABLE entries if any exist, else lowest metric overall.
 *
 * Fills routes[] (up to max entries, one per interface that has a default
 * route) and returns the entry count. *out_winner_ifindex is set to the
 * winning interface's index, or 0 if no default route was found at all. */
static int nm_scan_default_routes(struct nm_default_route *routes, int max, unsigned int *out_winner_ifindex)
{
	int count = 0;
	*out_winner_ifindex = 0;

	int sock = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	if (sock < 0) return 0;

	struct {
		struct nlmsghdr nlh;
		struct rtmsg rtm;
	} req;
	memset(&req, 0, sizeof(req));
	req.nlh.nlmsg_len = sizeof(req);
	req.nlh.nlmsg_type = RTM_GETROUTE;
	req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.nlh.nlmsg_seq = 1;
	req.rtm.rtm_family = AF_INET;

	if (send(sock, &req, req.nlh.nlmsg_len, 0) < 0) { close(sock); return 0; }

	int done = 0;
	char buf[8192];

	while (!done) {
		ssize_t len = recv(sock, buf, sizeof(buf), 0);
		if (len <= 0) break;

		struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
		for (; NLMSG_OK(nlh, (size_t)len); nlh = NLMSG_NEXT(nlh, len)) {
			if (nlh->nlmsg_type == NLMSG_DONE || nlh->nlmsg_type == NLMSG_ERROR) {
				done = 1;
				break;
			}
			if (nlh->nlmsg_type != RTM_NEWROUTE) continue;

			struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(nlh);
			if (rtm->rtm_dst_len != 0) continue; /* default route only */

			struct rtattr *rta = RTM_RTA(rtm);
			int rtl = (int)RTM_PAYLOAD(nlh);
			unsigned int oif = 0, metric = 0;
			struct in_addr gw = { 0 };
			int haveGw = 0;

			for (; RTA_OK(rta, rtl); rta = RTA_NEXT(rta, rtl)) {
				switch (rta->rta_type) {
				case RTA_OIF:      oif = *(unsigned int *)RTA_DATA(rta); break;
				case RTA_GATEWAY:  gw = *(struct in_addr *)RTA_DATA(rta); haveGw = 1; break;
				case RTA_PRIORITY: metric = *(unsigned int *)RTA_DATA(rta); break;
				}
			}
			if (!haveGw || !oif) continue;

			/* keep, per interface, its NM_MULTIHOME_RT_TABLE entry if there is
			 * one, else the first entry seen for it */
			struct nm_default_route *existing = NULL;
			for (int i = 0; i < count; i++) {
				if (routes[i].ifindex == oif) { existing = &routes[i]; break; }
			}
			if (existing) {
				if (rtm->rtm_table == NM_MULTIHOME_RT_TABLE)
					*existing = (struct nm_default_route){ oif, gw, metric, rtm->rtm_table };
			} else if (count < max) {
				routes[count++] = (struct nm_default_route){ oif, gw, metric, rtm->rtm_table };
			}
		}
	}
	close(sock);

	/* winner: lowest metric among NM_MULTIHOME_RT_TABLE entries if any exist,
	 * else lowest metric overall */
	int anyMultihome = 0;
	for (int i = 0; i < count; i++)
		if (routes[i].table == NM_MULTIHOME_RT_TABLE) { anyMultihome = 1; break; }

	int winner = -1;
	for (int i = 0; i < count; i++) {
		if (anyMultihome && routes[i].table != NM_MULTIHOME_RT_TABLE) continue;
		if (winner < 0 || routes[i].metric < routes[winner].metric)
			winner = i;
	}
	if (winner >= 0) *out_winner_ifindex = routes[winner].ifindex;

	return count;
}

/* IPv6 addresses from /proc/net/if_inet6 as a JSON array.
 * out is set to "" when no addresses are found. */
/* IPv6 scope byte from /proc/net/if_inet6 -> human label, matches ifconfig's "Scope:" */
static const char *nm_ipv6_scope_str(int scope)
{
	switch (scope) {
	case 0x00: return "global";
	case 0x10: return "host";
	case 0x20: return "link";
	case 0x40: return "site";
	case 0x80: return "compat";
	default:   return "other";
	}
}

static void nm_get_ipv6(const char *iface, char *out, size_t outsz)
{
	out[0] = '\0';
	FILE *f = fopen("/proc/net/if_inet6", "r");
	if (!f) return;

	char line[256];
	int count = 0;
	size_t off = 1; /* reserve space for opening '[' */
	out[0] = '[';

	while (fgets(line, sizeof(line), f)) {
		char hex[33], name[IFNAMSIZ];
		int idx, plen, scope, flags;
		if (sscanf(line, "%32s %x %x %x %x %15s",
		           hex, &idx, &plen, &scope, &flags, name) != 6)
			continue;
		if (strcmp(name, iface) != 0) continue;

		struct in6_addr a;
		for (int i = 0; i < 16; i++) {
			char b[3] = { hex[i * 2], hex[i * 2 + 1], '\0' };
			a.s6_addr[i] = (uint8_t)strtoul(b, NULL, 16);
		}
		char astr[INET6_ADDRSTRLEN];
		inet_ntop(AF_INET6, &a, astr, sizeof(astr));

		int n = snprintf(out + off, outsz - off,
		                 "%s{\"addr\":\"%s\",\"prefix\":%d,\"scope\":\"%s\"}",
		                 count ? "," : "", astr, plen, nm_ipv6_scope_str(scope));
		if (n > 0) off += n;
		count++;
	}
	fclose(f);
	if (count == 0) { out[0] = '\0'; return; }
	if (off < outsz) out[off++] = ']';
	out[off < outsz ? off : outsz - 1] = '\0';
}

/* WoL capability bitmask via ETHTOOL_GWOL; returns 0 if not supported/available */
static uint32_t nm_get_wol_supported(int sock, const char *iface)
{
	struct ifreq ifr;
	struct ethtool_wolinfo wol;
	memset(&ifr, 0, sizeof(ifr));
	memset(&wol, 0, sizeof(wol));
	strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
	wol.cmd = ETHTOOL_GWOL;
	ifr.ifr_data = (void *)&wol;
	if (ioctl(sock, SIOCETHTOOL, &ifr) < 0)
		return 0;
	return wol.supported;
}

/* Kernel module name from /sys/class/net/<iface>/device/driver[/module] symlink */
static void nm_get_driver(const char *iface, char *buf, size_t bufsz)
{
	char path[256];
	char link[256];
	ssize_t n;
	const char *slash;

	buf[0] = '\0';
	snprintf(path, sizeof(path), "/sys/class/net/%s/device/driver/module", iface);
	n = readlink(path, link, sizeof(link) - 1);
	if (n <= 0) {
		snprintf(path, sizeof(path), "/sys/class/net/%s/device/driver", iface);
		n = readlink(path, link, sizeof(link) - 1);
	}
	if (n > 0) {
		link[n] = '\0';
		slash = strrchr(link, '/');
		strncpy(buf, slash ? slash + 1 : link, bufsz - 1);
		buf[bufsz - 1] = '\0';
	}
}

/* Hardware ID: "VVVV:DDDD" (hex, no 0x prefix).
 * Tries PCI /sys/.../vendor+device first, then USB idVendor/idProduct. */
static void nm_get_hw_id(const char *iface, char *buf, size_t bufsz)
{
	char path[256];
	char tmp[16];
	FILE *f;
	char vendor[16] = {}, device[16] = {};

	buf[0] = '\0';

	/* PCI */
	snprintf(path, sizeof(path), "/sys/class/net/%s/device/vendor", iface);
	f = fopen(path, "r");
	if (f) {
		if (fgets(vendor, sizeof(vendor), f))
			vendor[strcspn(vendor, "\n\r")] = '\0';
		fclose(f);
	}
	snprintf(path, sizeof(path), "/sys/class/net/%s/device/device", iface);
	f = fopen(path, "r");
	if (f) {
		if (fgets(device, sizeof(device), f))
			device[strcspn(device, "\n\r")] = '\0';
		fclose(f);
	}
	if (vendor[0] && device[0]) {
		const char *v = strncmp(vendor, "0x", 2) == 0 ? vendor + 2 : vendor;
		const char *d = strncmp(device, "0x", 2) == 0 ? device + 2 : device;
		snprintf(buf, bufsz, "%s:%s", v, d);
		return;
	}

	/* USB: parent device has idVendor/idProduct */
	snprintf(path, sizeof(path), "/sys/class/net/%s/device/../idVendor", iface);
	f = fopen(path, "r");
	if (f) {
		if (fgets(tmp, sizeof(tmp), f)) {
			tmp[strcspn(tmp, "\n\r")] = '\0';
			strncpy(vendor, tmp, sizeof(vendor) - 1);
		}
		fclose(f);
	}
	snprintf(path, sizeof(path), "/sys/class/net/%s/device/../idProduct", iface);
	f = fopen(path, "r");
	if (f) {
		if (fgets(tmp, sizeof(tmp), f)) {
			tmp[strcspn(tmp, "\n\r")] = '\0';
			strncpy(device, tmp, sizeof(device) - 1);
		}
		fclose(f);
	}
	if (vendor[0] && device[0])
		snprintf(buf, bufsz, "%s:%s", vendor, device);
}

/* Physical bus the device hangs off ("usb", "pci", "platform", "sdio", ...)
 * from /sys/class/net/<iface>/device/subsystem symlink target. */
static void nm_get_bus(const char *iface, char *buf, size_t bufsz)
{
	char path[256];
	char link[256];
	ssize_t n;
	const char *slash;

	buf[0] = '\0';
	snprintf(path, sizeof(path), "/sys/class/net/%s/device/subsystem", iface);
	n = readlink(path, link, sizeof(link) - 1);
	if (n <= 0)
		return;
	link[n] = '\0';
	slash = strrchr(link, '/');
	strncpy(buf, slash ? slash + 1 : link, bufsz - 1);
	buf[bufsz - 1] = '\0';
}

/* Lines carrying these keys change on every scan (byte counters, timestamp)
 * and must not affect change detection, or every poll would look "changed". */
static int nm_line_is_volatile(const char *line, size_t len)
{
	static const char *const keys[] = { "\"rx_bytes\"", "\"tx_bytes\"", "\"updated\"", "\"bitrate_bps\"" };
	for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
		size_t klen = strlen(keys[k]);
		for (size_t i = 0; i + klen <= len; i++) {
			if (memcmp(line + i, keys[k], klen) == 0)
				return 1;
		}
	}
	return 0;
}

/* djb2 hash over buf, skipping volatile lines, to detect real state changes
 * across polls without being tripped up by ever-changing traffic counters. */
static unsigned long nm_content_hash(const char *s)
{
	unsigned long hash = 5381;
	const char *p = s;
	while (*p) {
		const char *nl = strchr(p, '\n');
		size_t len = nl ? (size_t)(nl - p) : strlen(p);
		if (!nm_line_is_volatile(p, len)) {
			hash = hash * 33 + len;
			for (size_t i = 0; i < len; i++)
				hash = hash * 33 + (unsigned char)p[i];
		}
		if (!nl)
			break;
		p = nl + 1;
	}
	return hash;
}

/* Returns 1 if the gathered state differs from the previous scan (ignoring
 * byte counters / timestamp), 0 otherwise. /var/run/netinfo is refreshed
 * either way so counters stay current for anyone reading the file directly.
 * Pass force=1 to always report "changed" (e.g. on client connect or a real
 * netlink/uevent event), bypassing the hash comparison. */
static int nm_gather_and_write(int force)
{
	static char buf[NETMON_BUF_SIZE];
	static unsigned long lastHash;
	static int haveHash;
	int off = 0;
	FILE *pf, *out;
	int sock;
	time_t t;
	struct tm *tm_val;
	char timebuf[32];
	char ipbuf[INET_ADDRSTRLEN];
	char macbuf[18];
	char ssid[NM_IW_ESSID_MAX + 1];
	char driverbuf[64];
	char hwidbuf[32];
	char busbuf[16];
	struct ifreq ifr;
	char line[256];
	int first = 1;

	time(&t);
	tm_val = gmtime(&t);
	if (tm_val)
		strftime(timebuf, sizeof(timebuf), "%Y-%m-%dT%H:%M:%SZ", tm_val);
	else
		strncpy(timebuf, "1970-01-01T00:00:00Z", sizeof(timebuf) - 1);

	nm_wpa_cache_round(1);
	sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock < 0) {
		LOG("netmon: socket: %s\n", strerror(errno));
		return 0;
	}

	pf = fopen("/proc/net/dev", "r");
	if (!pf) {
		LOG("netmon: cannot open /proc/net/dev: %s\n", strerror(errno));
		close(sock);
		return 0;
	}

	/* every interface's own default route (gw + metric) is reported below;
	 * the interface that owns the system's single active default gateway
	 * additionally gets "defgw": 1 (see nm_scan_default_routes()) */
	struct nm_default_route defRoutes[NM_MAX_DEFAULT_ROUTES];
	unsigned int defGwWinnerIfindex = 0;
	int defRouteCount = nm_scan_default_routes(defRoutes, NM_MAX_DEFAULT_ROUTES, &defGwWinnerIfindex);

	/* skip two header lines */
	if (!fgets(line, sizeof(line), pf) || !fgets(line, sizeof(line), pf)) {
		fclose(pf); close(sock); return 0;
	}

	off += snprintf(buf + off, sizeof(buf) - off,
		"{\n  \"updated\": \"%s\",\n  \"interfaces\": {\n", timebuf);

	while (fgets(line, sizeof(line), pf) && off < (int)sizeof(buf) - 300) {
		char *colon = strchr(line, ':');
		if (!colon) continue;
		*colon = '\0';
		char *iface = line;
		while (*iface == ' ' || *iface == '\t') iface++;
		if (strcmp(iface, "lo") == 0) continue;

		/* /proc/net/dev counters: rx_bytes is field 1, tx_bytes is field 9 */
		unsigned long long rxBytes = 0, txBytes = 0;
		sscanf(colon + 1, "%llu %*u %*u %*u %*u %*u %*u %*u %llu", &rxBytes, &txBytes);

		int wireless = nm_is_wireless(sock, iface);

		/* interface flags */
		memset(&ifr, 0, sizeof(ifr));
		strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
		int if_up = 0, if_running = 0, if_flags = 0;
		if (ioctl(sock, SIOCGIFFLAGS, &ifr) >= 0) {
			if_flags   = ifr.ifr_flags;
			if_up      = (ifr.ifr_flags & IFF_UP)      != 0;
			if_running = (ifr.ifr_flags & IFF_RUNNING) != 0;
		}
		int vpn = !wireless && nm_is_vpn((short)if_flags, iface);

		/* MAC */
		macbuf[0] = '\0';
		memset(&ifr, 0, sizeof(ifr));
		strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
		if (ioctl(sock, SIOCGIFHWADDR, &ifr) >= 0) {
			unsigned char *m = (unsigned char *)ifr.ifr_hwaddr.sa_data;
			snprintf(macbuf, sizeof(macbuf), "%02x:%02x:%02x:%02x:%02x:%02x",
				m[0], m[1], m[2], m[3], m[4], m[5]);
		}

		/* MTU */
		int mtu = -1;
		memset(&ifr, 0, sizeof(ifr));
		strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
		if (ioctl(sock, SIOCGIFMTU, &ifr) >= 0)
			mtu = ifr.ifr_mtu;

		/* IPv4 address + prefix + mask + broadcast + gateway */
		ipbuf[0] = '\0';
		char maskbuf[INET_ADDRSTRLEN] = {};
		char brdbuf[INET_ADDRSTRLEN] = {};
		char gwbuf[INET_ADDRSTRLEN] = {};
		unsigned int gwMetric = 0;
		int haveGwMetric = 0;
		int isDefGw = 0;
		int prefix = -1;
		memset(&ifr, 0, sizeof(ifr));
		strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
		if (ioctl(sock, SIOCGIFADDR, &ifr) >= 0) {
			inet_ntop(AF_INET,
				&((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr,
				ipbuf, sizeof(ipbuf));
			memset(&ifr, 0, sizeof(ifr));
			strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
			if (ioctl(sock, SIOCGIFNETMASK, &ifr) >= 0) {
				struct in_addr *nm_addr = &((struct sockaddr_in *)&ifr.ifr_netmask)->sin_addr;
				inet_ntop(AF_INET, nm_addr, maskbuf, sizeof(maskbuf));
				prefix = __builtin_popcount(ntohl(nm_addr->s_addr));
			}
			memset(&ifr, 0, sizeof(ifr));
			strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
			if (ioctl(sock, SIOCGIFBRDADDR, &ifr) >= 0) {
				inet_ntop(AF_INET,
					&((struct sockaddr_in *)&ifr.ifr_broadaddr)->sin_addr,
					brdbuf, sizeof(brdbuf));
			}
			unsigned int ifindex = if_nametoindex(iface);
			for (int i = 0; i < defRouteCount; i++) {
				if (defRoutes[i].ifindex != ifindex) continue;
				gwMetric = defRoutes[i].metric;
				haveGwMetric = 1;
				inet_ntop(AF_INET, &defRoutes[i].gw, gwbuf, sizeof(gwbuf));
				isDefGw = (ifindex == defGwWinnerIfindex);
				break;
			}
		}

		/* IPv6 addresses */
		char ip6buf[512] = {};
		nm_get_ipv6(iface, ip6buf, sizeof(ip6buf));

		/* driver module name + hardware ID (PCI or USB) + bus */
		nm_get_driver(iface, driverbuf, sizeof(driverbuf));
		nm_get_hw_id(iface, hwidbuf, sizeof(hwidbuf));
		nm_get_bus(iface, busbuf, sizeof(busbuf));

		const char *iftype = wireless ? "wlan" : (vpn ? "vpn" : "lan");

		if (verbose)
			LOG("netmon: iface=%s type=%s up=%d running=%d mac=%s ip=%s/%d driver=%s hw=%s bus=%s\n",
				iface, iftype,
				if_up, if_running, macbuf,
				ipbuf[0] ? ipbuf : "-", prefix,
				driverbuf[0] ? driverbuf : "-",
				hwidbuf[0]   ? hwidbuf   : "-",
				busbuf[0]    ? busbuf    : "-");

		if (!first)
			off += snprintf(buf + off, sizeof(buf) - off, ",\n");
		first = 0;

		off += snprintf(buf + off, sizeof(buf) - off,
			"    \"%s\": {\n"
			"      \"type\": \"%s\",\n"
			"      \"up\": %s,\n"
			"      \"running\": %s,\n"
			"      \"mac\": \"%s\",\n"
			"      \"rx_bytes\": %llu,\n"
			"      \"tx_bytes\": %llu",
			iface,
			iftype,
			if_up      ? "true" : "false",
			if_running ? "true" : "false",
			macbuf,
			rxBytes,
			txBytes);

		if (mtu >= 0)
			off += snprintf(buf + off, sizeof(buf) - off,
				",\n      \"mtu\": %d", mtu);

		if (ipbuf[0]) {
			off += snprintf(buf + off, sizeof(buf) - off,
				",\n      \"ip4\": \"%s\"", ipbuf);
			if (maskbuf[0])
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"mask\": \"%s\"", maskbuf);
			if (prefix >= 0)
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"prefix4\": %d", prefix);
			if (brdbuf[0])
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"brd\": \"%s\"", brdbuf);
			if (gwbuf[0])
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"gw\": \"%s\"", gwbuf);
			if (haveGwMetric)
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"metric\": %u", gwMetric);
			if (isDefGw)
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"defgw\": 1");
		}
		if (ip6buf[0])
			off += snprintf(buf + off, sizeof(buf) - off,
				",\n      \"ip6\": %s", ip6buf);

		if (wireless) {
			ssid[0] = '\0';
			char bssidbuf[18] = {};
			int link = if_running, freq_mhz = 0, sig = 0;
			if (wireless == NM_WIFI_WEXT) {
				nm_get_wlan_ssid(sock, iface, ssid, sizeof(ssid));
				if (if_running) {
					nm_get_wlan_bssid(sock, iface, bssidbuf, sizeof(bssidbuf));
					freq_mhz = nm_get_wlan_freq_mhz(sock, iface);
					sig = nm_get_wlan_signal(sock, iface);
				}
			} else if (if_running) {
				link = nm_get_association(iface, ssid, bssidbuf, &freq_mhz);
			}
			int bitrate = link ? nm_get_wlan_bitrate(sock, iface, bssidbuf, wireless == NM_WIFI_CFG80211 ? &sig : NULL) : 0;

			off += snprintf(buf + off, sizeof(buf) - off,
				",\n      \"link\": %s", link ? "true" : "false");
			off += snprintf(buf + off, sizeof(buf) - off,
				",\n      \"ssid\": \"");
			for (char *p = ssid; *p && off + 4 < (int)sizeof(buf); p++) {
				if (*p == '"' || *p == '\\')
					buf[off++] = '\\';
				if ((unsigned char)*p >= 0x20)
					buf[off++] = *p;
			}
			off += snprintf(buf + off, sizeof(buf) - off, "\"");
			if (bssidbuf[0])
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"bssid\": \"%s\"", bssidbuf);
			if (freq_mhz > 0) {
				int ch = nm_freq_to_channel(freq_mhz);
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"freq_mhz\": %d", freq_mhz);
				if (ch > 0)
					off += snprintf(buf + off, sizeof(buf) - off,
						",\n      \"channel\": %d", ch);
			}
			if (bitrate > 0)
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"bitrate_bps\": %d", bitrate);
			if (sig != 0)
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"signal_dbm\": %d", sig);
			if (link) {
				char keyMgmt[64] = {}, pairwise[64] = {};
				nm_get_wpa_status_cached(iface, bssidbuf, ssid, keyMgmt, sizeof(keyMgmt), pairwise, sizeof(pairwise));
				if (keyMgmt[0])
					off += snprintf(buf + off, sizeof(buf) - off,
						",\n      \"key_mgmt\": \"%s\"", keyMgmt);
				if (pairwise[0])
					off += snprintf(buf + off, sizeof(buf) - off,
						",\n      \"pairwise_cipher\": \"%s\"", pairwise);
			}
			if (verbose)
				LOG("netmon:   wlan link=%d ssid='%s' bssid=%s freq=%d ch=%d rate=%d sig=%d\n",
					link, ssid, bssidbuf,
					freq_mhz, nm_freq_to_channel(freq_mhz), bitrate, sig);
		} else {
			int link = nm_get_link(sock, iface);
			int speed = -1, duplex = -1, port = -1, xcvr = -1, autoneg = -1;
			uint32_t supported = 0;
			nm_get_eth_info(sock, iface, &speed, &duplex, &port, &xcvr, &autoneg, &supported);

			off += snprintf(buf + off, sizeof(buf) - off,
				",\n      \"link\": %s", link > 0 ? "true" : "false");
			if (speed > 0)
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"speed\": %d", speed);
			if (duplex >= 0)
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"duplex\": \"%s\"", duplex == 1 ? "full" : "half");
			const char *port_s = (port >= 0) ? nm_port_str((uint8_t)port) : NULL;
			if (port_s)
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"port\": \"%s\"", port_s);
			if (xcvr == 0)
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"transceiver\": \"internal\"");
			else if (xcvr == 1)
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"transceiver\": \"external\"");
			if (autoneg >= 0)
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"autoneg\": %s", autoneg ? "true" : "false");
			uint32_t wol = nm_get_wol_supported(sock, iface);
			if (wol)
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"wol_supported\": %u", wol);
			if (supported)
				off += snprintf(buf + off, sizeof(buf) - off,
					",\n      \"link_supported\": %u", supported);
			if (verbose)
				LOG("netmon:   lan  link=%d speed=%d duplex=%s port=%s xcvr=%d autoneg=%d wol=0x%x supported=0x%x\n",
					link, speed,
					duplex == 1 ? "full" : duplex == 0 ? "half" : "?",
					port_s ? port_s : "?", xcvr, autoneg, wol, supported);
		}

		if (driverbuf[0])
			off += snprintf(buf + off, sizeof(buf) - off,
				",\n      \"driver\": \"%s\"", driverbuf);
		if (hwidbuf[0])
			off += snprintf(buf + off, sizeof(buf) - off,
				",\n      \"hw_id\": \"%s\"", hwidbuf);
		if (busbuf[0])
			off += snprintf(buf + off, sizeof(buf) - off,
				",\n      \"bus\": \"%s\"", busbuf);

		off += snprintf(buf + off, sizeof(buf) - off, "\n    }");
	}
	fclose(pf);
	close(sock);
	nm_wpa_cache_round(0);

	off += snprintf(buf + off, sizeof(buf) - off, "\n  }\n}\n");

	out = fopen(NETINFO_TMP, "w");
	if (out) {
		fputs(buf, out);
		fclose(out);
		rename(NETINFO_TMP, NETINFO_PATH);
		if (verbose)
			LOG("netmon: wrote %s (%d bytes)\n", NETINFO_PATH, off);
	} else {
		LOG("netmon: cannot write %s: %s\n", NETINFO_TMP, strerror(errno));
	}

	unsigned long hash = nm_content_hash(buf);
	int changed = force || !haveHash || hash != lastHash;
	lastHash = hash;
	haveHash = 1;
	return changed;
}

/* ============================================================
 * Event push socket + event building
 * ============================================================ */

static int nm_setup_event_server(void)
{
	struct sockaddr_un sa;
	int srv;
	unlink(NET_SOCKET_NAME);
	srv = socket(AF_UNIX, SOCK_STREAM, 0);
	if (srv < 0) { LOG("netmon: event socket: %s\n", strerror(errno)); return -1; }
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	strncpy(sa.sun_path, NET_SOCKET_NAME, sizeof(sa.sun_path) - 1);
	if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		LOG("netmon: event bind: %s\n", strerror(errno));
		close(srv); return -1;
	}
	chmod(NET_SOCKET_NAME, 0600);
	listen(srv, 1);
	if (verbose) LOG("netmon: event socket ready: %s\n", NET_SOCKET_NAME);
	return srv;
}

/* Send msg to client; closes and returns -1 on error. */
static int nm_send_to_client(int cli, const char *msg, size_t len)
{
	if (cli < 0) return cli;
	if (send(cli, msg, len, MSG_NOSIGNAL) < 0) {
		if (verbose) LOG("netmon: client disconnected\n");
		close(cli);
		return -1;
	}
	return cli;
}

/* Append a formatted event line to evtbuf; returns new offset. */
static int nm_evt(char *evtbuf, int off, int max, const char *fmt, ...)
{
	va_list ap;
	int n;
	if (off >= max - 1) return off;
	va_start(ap, fmt);
	n = vsnprintf(evtbuf + off, max - off, fmt, ap);
	va_end(ap);
	return (n > 0 && off + n < max) ? off + n : off;
}

/* ============================================================
 * NETLINK_ROUTE parser → structured event lines
 * ============================================================ */

static struct timespec g_netmonStart;
static int g_linkSuppressed;	/* set when a LINK line was muted, so the loop still refreshes netinfo + UPDATE */

static int nm_link_muted(void)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return (now.tv_sec - g_netmonStart.tv_sec) < LINK_MUTE_SEC;
}

static int nm_handle_rtnetlink(int nls, char *evtbuf, int evtmax)
{
	char buf[8192];
	ssize_t len = recv(nls, buf, sizeof(buf), MSG_DONTWAIT);
	if (len <= 0) return 0;

	int off = 0;
	struct nlmsghdr *nlh = (struct nlmsghdr *)buf;

	for (; NLMSG_OK(nlh, (unsigned int)len); nlh = NLMSG_NEXT(nlh, len)) {
		if (nlh->nlmsg_type == NLMSG_DONE || nlh->nlmsg_type == NLMSG_ERROR)
			break;

		if (nlh->nlmsg_type == RTM_NEWLINK || nlh->nlmsg_type == RTM_DELLINK) {
			struct ifinfomsg *ifi = (struct ifinfomsg *)NLMSG_DATA(nlh);
			char ifname[IFNAMSIZ] = {0};
			if_indextoname(ifi->ifi_index, ifname);
			if (!ifname[0] || strcmp(ifname, "lo") == 0) continue;

			if (nlh->nlmsg_type == RTM_DELLINK) {
				if (verbose) LOG("netmon: RTM_DELLINK %s\n", ifname);
				off = nm_evt(evtbuf, off, evtmax, "IFACE_REMOVE,%s\n", ifname);
			} else {
				/* up: administrative state (ifconfig up/down), matches the
				 * "up" field in the full JSON scan / adapter.kernelUp.
				 * running: carrier/association state (cable present resp.
				 * associated to an AP), matches "running"/adapter.kernelLink.
				 * These are independent — WLAN stays running=0 until
				 * associated regardless of admin state. */
				int up = (ifi->ifi_flags & IFF_UP) != 0;
				int running = (ifi->ifi_flags & IFF_RUNNING) != 0;
				if (verbose) LOG("netmon: RTM_NEWLINK %s up=%d running=%d\n", ifname, up, running);
				if (nm_link_muted())
					g_linkSuppressed = 1;
				else
					off = nm_evt(evtbuf, off, evtmax, "LINK,%s,%s,%s\n", ifname,
						up ? "up" : "down", running ? "up" : "down");
				if (up) {
					int s = socket(AF_INET, SOCK_DGRAM, 0);
					if (s >= 0) {
						if (nm_is_wireless(s, ifname))
							off = nm_evt(evtbuf, off, evtmax, "SCAN_TRIGGER,%s\n", ifname);
						close(s);
					}
				}
			}
		}
		else if (nlh->nlmsg_type == RTM_NEWADDR || nlh->nlmsg_type == RTM_DELADDR) {
			struct ifaddrmsg *ifa = (struct ifaddrmsg *)NLMSG_DATA(nlh);
			if (ifa->ifa_family != AF_INET) continue;

			char ifname[IFNAMSIZ] = {0};
			if_indextoname(ifa->ifa_index, ifname);
			if (!ifname[0] || strcmp(ifname, "lo") == 0) continue;

			char ipbuf[INET_ADDRSTRLEN] = {0};
			int rtalen = IFA_PAYLOAD(nlh);
			struct rtattr *rta;
			for (rta = IFA_RTA(ifa); RTA_OK(rta, rtalen); rta = RTA_NEXT(rta, rtalen)) {
				if (rta->rta_type == IFA_LOCAL) {
					inet_ntop(AF_INET, RTA_DATA(rta), ipbuf, sizeof(ipbuf));
					break;
				}
			}
			if (verbose) LOG("netmon: RTM_%sADDR %s %s/%d\n",
				nlh->nlmsg_type == RTM_NEWADDR ? "NEW" : "DEL",
				ifname, ipbuf, ifa->ifa_prefixlen);
			off = nm_evt(evtbuf, off, evtmax, "IP,%s,%s/%d\n",
				ifname, ipbuf, ifa->ifa_prefixlen);
		}
		else if (nlh->nlmsg_type == RTM_NEWROUTE || nlh->nlmsg_type == RTM_DELROUTE) {
			struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(nlh);
			if (rtm->rtm_family != AF_INET || rtm->rtm_dst_len != 0) continue; /* only default-route changes affect gw reporting */

			struct rtattr *rta = RTM_RTA(rtm);
			int rtl = (int)RTM_PAYLOAD(nlh);
			unsigned int oif = 0;
			for (; RTA_OK(rta, rtl); rta = RTA_NEXT(rta, rtl)) {
				if (rta->rta_type == RTA_OIF) { oif = *(unsigned int *)RTA_DATA(rta); break; }
			}

			char ifname[IFNAMSIZ] = {0};
			if (oif) if_indextoname(oif, ifname);
			if (!ifname[0] || strcmp(ifname, "lo") == 0) continue;

			if (verbose) LOG("netmon: RTM_%sROUTE default via %s\n",
				nlh->nlmsg_type == RTM_NEWROUTE ? "NEW" : "DEL", ifname);
			off = nm_evt(evtbuf, off, evtmax, "ROUTE,%s\n", ifname);
		}
	}
	return off;
}

/* ============================================================
 * NETLINK_KOBJECT_UEVENT parser → IFACE_ADD / IFACE_REMOVE
 * ============================================================ */

static int nm_handle_uevent(int uev_sock, char *evtbuf, int evtmax)
{
	char buf[4096];
	ssize_t len = recv(uev_sock, buf, sizeof(buf) - 1, MSG_DONTWAIT);
	if (len <= 0) return 0;
	buf[len] = '\0';

	char action[32] = {0}, subsystem[32] = {0}, iface[IFNAMSIZ] = {0};
	char *p = buf, *end = buf + len, *eq;

	/* skip binary libudev header if present (udevd re-broadcast) */
	if (len > 7 && !strncmp(p, "libudev", 7)) {
		while (p < end && *p) p++;
		if (p < end) p++;
	} else {
		/* raw kernel uevent: first string is "ACTION@devpath" */
		char *at = (char *)memchr(p, '@', end - p);
		if (at) {
			size_t al = (size_t)(at - p) < sizeof(action) - 1
				? (size_t)(at - p) : sizeof(action) - 1;
			memcpy(action, p, al);
		}
		while (p < end && *p) p++;
		if (p < end) p++;
	}

	while (p < end) {
		if (!*p) { p++; continue; }
		eq = (char *)memchr(p, '=', end - p);
		if (!eq) { while (p < end && *p) p++; if (p < end) p++; continue; }
		*eq = '\0';
		if (!strcmp(p, "ACTION")    && !action[0])    strncpy(action,    eq + 1, sizeof(action)    - 1);
		else if (!strcmp(p, "SUBSYSTEM"))              strncpy(subsystem, eq + 1, sizeof(subsystem) - 1);
		else if (!strcmp(p, "INTERFACE"))              strncpy(iface,     eq + 1, sizeof(iface)     - 1);
		*eq = '=';
		while (p < end && *p) p++;
		if (p < end) p++;
	}

	if (strcmp(subsystem, "net") != 0 || !iface[0] || strcmp(iface, "lo") == 0)
		return 0;

	int off = 0;
	if (!strcmp(action, "add")) {
		if (verbose) LOG("netmon: uevent IFACE_ADD %s\n", iface);
		off = nm_evt(evtbuf, off, evtmax, "IFACE_ADD,%s\n", iface);
	} else if (!strcmp(action, "remove")) {
		if (verbose) LOG("netmon: uevent IFACE_REMOVE %s\n", iface);
		off = nm_evt(evtbuf, off, evtmax, "IFACE_REMOVE,%s\n", iface);
	}
	return off;
}

/* ============================================================
 * Network monitor thread
 * ============================================================ */

static void *monitor_thread(void *arg)
{
	int nls = -1, uev_sock = -1, net_srv = -1, net_cli = -1;
	struct sockaddr_nl sa;
	(void)arg;

	if (verbose) LOG("netmon: thread started\n");
	clock_gettime(CLOCK_MONOTONIC, &g_netmonStart);

	/* NETLINK_ROUTE: link-state, IP-address and default-route events.
	 * RTMGRP_IPV4_ROUTE is needed so a default-route add (e.g. DHCP adding
	 * the route slightly after the address) triggers an immediate refresh
	 * instead of waiting for the POLL_INTERVAL_SEC fallback. */
	nls = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	if (nls < 0) { LOG("netmon: netlink socket: %s\n", strerror(errno)); goto out; }
	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	sa.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE;
	if (bind(nls, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		LOG("netmon: netlink bind: %s\n", strerror(errno)); goto out;
	}

	/* NETLINK_KOBJECT_UEVENT: interface add / remove (e.g. USB WLAN stick) */
	uev_sock = socket(AF_NETLINK, SOCK_DGRAM, NETLINK_KOBJECT_UEVENT);
	if (uev_sock >= 0) {
		struct sockaddr_nl unl;
		memset(&unl, 0, sizeof(unl));
		unl.nl_family = AF_NETLINK;
		unl.nl_groups = 0xFFFFFFFF;
		if (bind(uev_sock, (struct sockaddr *)&unl, sizeof(unl)) < 0) {
			LOG("netmon: uevent bind: %s\n", strerror(errno));
			close(uev_sock); uev_sock = -1;
		}
	} else {
		LOG("netmon: uevent socket: %s\n", strerror(errno));
	}

	/* AF_UNIX SOCK_STREAM push socket for NetworkManager */
	net_srv = nm_setup_event_server();

	nm_gather_and_write(1); /* initial scan */

	/* unattended SMB/NFS discovery (see NETSCAN block below) - own thread,
	 * since its "wait for an IP" step can block indefinitely and must not
	 * hold up this thread's own event loop below */
	pthread_t autoscanTid;
	if (pthread_create(&autoscanTid, NULL, nm_autoscan_thread, NULL) == 0)
		pthread_detach(autoscanTid);
	else if (verbose)
		LOG("netscan: autoscan thread create failed: %s\n", strerror(errno));

	while (running) {
		fd_set fds;
		struct timeval tv;
		int nfds = 0, r;
		char evtbuf[512];
		int evtlen = 0;

#define ADDFD(fd) do { if ((fd) >= 0) { FD_SET((fd), &fds); if ((fd) >= nfds) nfds = (fd) + 1; } } while (0)
		FD_ZERO(&fds);
		ADDFD(nls);
		ADDFD(uev_sock);
		ADDFD(g_stop_pipe[0]);
		ADDFD(net_srv);
		ADDFD(net_cli);
#undef ADDFD

		tv.tv_sec = POLL_INTERVAL_SEC; tv.tv_usec = 0;
		r = select(nfds, &fds, NULL, NULL, &tv);

		if (!running) break;
		if (r < 0) { if (errno == EINTR) continue; break; }
		if (g_stop_pipe[0] >= 0 && FD_ISSET(g_stop_pipe[0], &fds)) break;

		/* accept new NetworkManager client (replaces any existing one) */
		if (net_srv >= 0 && FD_ISSET(net_srv, &fds)) {
			int nc = accept(net_srv, NULL, NULL);
			if (nc >= 0) {
				if (net_cli >= 0) close(net_cli);
				net_cli = nc;
				if (verbose) LOG("netmon: client connected\n");
				/* force a fresh scan and send current state immediately */
				nm_gather_and_write(1);
				net_cli = nm_send_to_client(net_cli, "UPDATE\n", 7);
			}
		}

		/* detect client disconnect (data / EOF on client fd) */
		if (net_cli >= 0 && FD_ISSET(net_cli, &fds)) {
			char tmp[8];
			if (recv(net_cli, tmp, sizeof(tmp), MSG_DONTWAIT) <= 0) {
				if (verbose) LOG("netmon: client disconnected\n");
				close(net_cli); net_cli = -1;
			}
		}

		/* NETLINK_ROUTE events → parse to specific event lines */
		if (nls >= 0 && FD_ISSET(nls, &fds))
			evtlen += nm_handle_rtnetlink(nls, evtbuf + evtlen, (int)sizeof(evtbuf) - evtlen);

		/* KOBJECT_UEVENT → IFACE_ADD / IFACE_REMOVE */
		if (uev_sock >= 0 && FD_ISSET(uev_sock, &fds))
			evtlen += nm_handle_uevent(uev_sock, evtbuf + evtlen, (int)sizeof(evtbuf) - evtlen);

		if (evtlen > 0 || g_linkSuppressed) {
			/* specific events: gather first so /var/run/netinfo is fresh.
			 * Also push UPDATE so the client does a full resync — the
			 * specific event handlers (LINK/IP/...) only touch a few
			 * fields, not everything nm_gather_and_write() just refreshed.
			 * A muted LINK line leaves evtlen at 0, but the state change
			 * must still reach netinfo and the client. */
			g_linkSuppressed = 0;
			nm_gather_and_write(1);
			if (evtlen > 0)
				net_cli = nm_send_to_client(net_cli, evtbuf, evtlen);
			net_cli = nm_send_to_client(net_cli, "UPDATE\n", 7);
		} else if (r == 0) {
			/* fallback poll timeout */
			if (verbose) LOG("netmon: poll timeout – refreshing\n");
			if (nm_gather_and_write(0)) {
				net_cli = nm_send_to_client(net_cli, "UPDATE\n", 7);
			} else if (verbose) {
				LOG("netmon: poll timeout – no change, skipping notify\n");
			}
		}
	}

out:
	if (net_cli >= 0) close(net_cli);
	if (net_srv >= 0) { close(net_srv); unlink(NET_SOCKET_NAME); }
	if (uev_sock >= 0) close(uev_sock);
	if (nls >= 0) close(nls);
	if (verbose) LOG("netmon: thread stopped\n");
	return NULL;
}

/* Probes block for their whole timeout, so they must not hold up the accept loop:
 * each runs on a detached thread that owns the client socket until it replies. */
struct probeRequest
{
	int fd;
	unsigned long reqId;
	char msg[300];
};

static int isProbeAction(const char *type)
{
	return strcmp(type, CMD_PING) == 0 || strcmp(type, CMD_RESOLVE) == 0 || strcmp(type, CMD_NETSCAN) == 0;
}

static int exitCodeOf(int rc)
{
	if (rc < 0)
		return 127;
	if (WIFEXITED(rc))
		return WEXITSTATUS(rc);
	return 1;
}

static void *probeThread(void *arg)
{
	struct probeRequest *req = arg;
	int exitcode = exitCodeOf(processMessage(req->msg));
	char reply[64];
	snprintf(reply, sizeof(reply),
	         exitcode == 0 ? "DONE %lu %d\n" : "ERROR %lu %d\n",
	         req->reqId, exitcode);
	ssize_t wr = send(req->fd, reply, strlen(reply), MSG_NOSIGNAL);
	if (verbose)
		LOG("write %s --> %zd\n", reply, wr);
	close(req->fd);
	free(req);
	return NULL;
}

/* Returns 1 when the request was handed over to a thread, which then owns fd. */
static int startProbeThread(int fd, unsigned long reqId, const char *msg)
{
	struct probeRequest *req = malloc(sizeof(*req));
	if (!req)
		return 0;
	req->fd = fd;
	req->reqId = reqId;
	strncpy(req->msg, msg, sizeof(req->msg) - 1);
	req->msg[sizeof(req->msg) - 1] = '\0';

	pthread_t tid;
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	int rc = pthread_create(&tid, &attr, probeThread, req);
	pthread_attr_destroy(&attr);
	if (rc != 0)
	{
		LOG("probe: pthread_create failed: %s\n", strerror(rc));
		free(req);
		return 0;
	}
	return 1;
}

int main(int argc, char **argv)
{

	int sock, msgsock, rval;
	struct sockaddr_un server;
	char buf[256];
	int c = 0;

	log_stream = stdout;

	struct sigaction sa;
	sa.sa_handler = handle_signal;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0; /* no SA_RESTART: let accept() return EINTR */
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);

	while ((c = getopt(argc, argv, "vl:")) != -1)
	{
		if (c == 'v')
			verbose = 1;
		else if (c == 'l')
		{
			FILE *lf = fopen(optarg, "a");
			if (lf)
				log_stream = lf;
			else
				fprintf(stderr, "cannot open log file %s: %s\n", optarg, strerror(errno));
		}
	}

	if (unlink(CMD_SOCKET_NAME) == -1 && errno != ENOENT)
	{
		perror("delete server socket");
		exit(1);
	}

	sock = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sock < 0)
	{
		perror("opening stream socket");
		exit(1);
	}
	server.sun_family = AF_UNIX;
	strncpy(server.sun_path, CMD_SOCKET_NAME, sizeof(server.sun_path) - 1);
	server.sun_path[sizeof(server.sun_path) - 1] = '\0';
	if (bind(sock, (struct sockaddr *)&server, sizeof(struct sockaddr_un)))
	{
		perror("binding stream socket");
		exit(1);
	}
	chmod(CMD_SOCKET_NAME, 0600);

	LOG("Start\n");

	if (pipe(g_stop_pipe) < 0)
		LOG("stop pipe: %s\n", strerror(errno));

	if (pthread_create(&g_monitor_tid, NULL, monitor_thread, NULL) != 0)
		LOG("netmon: pthread_create failed: %s\n", strerror(errno));

	listen(sock, 5);
	while (running)
	{
		msgsock = accept(sock, 0, 0);
		if (msgsock == -1)
		{
			if (errno == EINTR)
				break;
			perror("accept");
		}
		else
		{
			int handedOff = 0;
			do
			{
				memset(buf, 0, sizeof(buf));
				if ((rval = read(msgsock, buf, sizeof(buf) - 1)) < 0)
				{
					perror("reading stream message");
				}
				else
				{
					if (strlen(buf) > 0)
					{
						if (verbose)
							LOG("processMessage %zu --> '%s' \n", strlen(buf), buf);

						if (strncmp(buf, "ACTION ", 7) == 0)
						{
							/* New line-based protocol:
							 * Client sends: "ACTION <id> <TYPE> [<data>]\n"
							 * Daemon replies: "DONE <id> <exitcode>\n"
							 *              or "ERROR <id> <exitcode>\n"
							 */
							char *p = buf + 7;
							unsigned long reqId = strtoul(p, &p, 10);
							while (*p == ' ') p++;
							/* extract action type (up to next space or newline) */
							char ntype[32] = {};
							size_t ti = 0;
							while (*p && *p != ' ' && *p != '\n' && *p != '\r' && ti < sizeof(ntype) - 1)
								ntype[ti++] = *p++;
							while (*p == ' ') p++;
							/* rest of line is data; strip trailing newline */
							size_t dlen = strlen(p);
							while (dlen > 0 && (p[dlen - 1] == '\n' || p[dlen - 1] == '\r'))
								p[--dlen] = '\0';
							/* reconstruct as "TYPE,data" or "TYPE" for processMessage */
							char msg[300];
							if (dlen > 0)
								snprintf(msg, sizeof(msg), "%s,%s", ntype, p);
							else
								strncpy(msg, ntype, sizeof(msg) - 1);
							if (isProbeAction(ntype) && startProbeThread(msgsock, reqId, msg))
							{
								handedOff = 1;
								break;
							}
							int exitcode = exitCodeOf(processMessage(msg));
							char reply[64];
							snprintf(reply, sizeof(reply),
							         exitcode == 0 ? "DONE %lu %d\n" : "ERROR %lu %d\n",
							         reqId, exitcode);
							ssize_t wr = send(msgsock, reply, strlen(reply), MSG_NOSIGNAL);
							if (verbose)
								LOG("write %s --> %zd\n", reply, wr);
						}
						else
						{
							/* Legacy null-terminated protocol: "COMMAND,data\0" → "RC:<n>" */
							int exitcode = exitCodeOf(processMessage(buf));
							char reply[16];
							snprintf(reply, sizeof(reply), "RC:%d", exitcode);
							ssize_t wr = send(msgsock, reply, strlen(reply), MSG_NOSIGNAL);
							if (verbose)
								LOG("write %s --> %zd\n", reply, wr);
						}
					}
				}
			} while (rval > 0);
			if (!handedOff)
				close(msgsock);
		}
	}
	close(sock);
	unlink(CMD_SOCKET_NAME);

	pthread_join(g_monitor_tid, NULL);

	if (g_stop_pipe[0] >= 0) close(g_stop_pipe[0]);
	if (g_stop_pipe[1] >= 0) close(g_stop_pipe[1]);

	LOG("END\n");

	return EXIT_SUCCESS;
}

static unsigned short icmpChecksum(const void *buf, int len)
{
	const unsigned short *p = buf;
	unsigned int sum = 0;
	while (len > 1) {
		sum += *p++;
		len -= 2;
	}
	if (len == 1)
		sum += *(const unsigned char *)p;
	sum = (sum >> 16) + (sum & 0xffff);
	sum += (sum >> 16);
	return (unsigned short)~sum;
}

/* One ICMP echo request sent through iface, waits up to timeoutMs for a matching
 * reply. Returns 0 if a reply was received, 1 otherwise. host may be a
 * dotted-quad or a hostname (resolved via getaddrinfo).
 *
 * Only the sending socket is bound to iface. When another interface holds an
 * address in the same subnet, the peer's ARP entry for our address can point at
 * that sibling interface, so the reply arrives there; a receiving socket bound
 * to iface would never see it and every ping would time out. The request itself
 * still leaves through iface, which is what is being tested here. Id and
 * sequence number make the reply unambiguous. */
/* Socket for the echo reply. AF_PACKET sees the frame before the routing code
 * does, which an IP socket does not: with rp_filter strict (the default here) a
 * reply that arrives on a sibling interface is discarded when the kernel's best
 * route back to the host points at yet another one. Only ICMP is passed up, the
 * rest of the box's traffic is dropped in the kernel. SOCK_DGRAM strips the link
 * layer, so the payload starts at the IP header, same as on a raw IP socket. */
static int openReplySocket(void)
{
	static struct sock_filter icmpOnly[] = {
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 9),  /* Protocol field of the IP header. */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_ICMP, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, 0xFFFF),
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	static struct sock_fprog prog = {
		.len = sizeof(icmpOnly) / sizeof(icmpOnly[0]),
		.filter = icmpOnly,
	};

	int sock = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
	if (sock >= 0) {
		if (setsockopt(sock, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) == 0)
			return sock;
		close(sock);  /* Without the filter every IP packet would come up here. */
	}
	if (verbose)
		LOG("ping: no packet socket (%s), falling back to a raw socket\n", strerror(errno));
	return socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
}

static int doPing(const char *iface, const char *host, int timeoutMs)
{
	static unsigned int pingSeq = 0;  /* Shared by the probe threads. */

	struct addrinfo hints, *res = NULL;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_RAW;
	if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res)
		return 1;
	struct sockaddr_in dst = *(struct sockaddr_in *)res->ai_addr;
	freeaddrinfo(res);

	int sock = openReplySocket();
	if (sock < 0)
		return 1;

	int txSock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (txSock < 0) {
		close(sock);
		return 1;
	}

	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
	if (setsockopt(txSock, SOL_SOCKET, SO_BINDTODEVICE, &ifr, sizeof(ifr)) < 0) {
		close(txSock);
		close(sock);
		return 1;
	}

	unsigned short pid = (unsigned short)(getpid() & 0xFFFF);
	unsigned short seq = (unsigned short)__sync_add_and_fetch(&pingSeq, 1);
	struct __attribute__((packed)) {
		unsigned char type, code;
		unsigned short checksum, id, seq;
		char payload[5];
	} pkt;
	pkt.type = 8;
	pkt.code = 0;
	pkt.checksum = 0;
	pkt.id = htons(pid);
	pkt.seq = htons(seq);
	memcpy(pkt.payload, "e2net", 5);
	pkt.checksum = icmpChecksum(&pkt, sizeof(pkt));

	dst.sin_port = 0;
	if (sendto(txSock, &pkt, sizeof(pkt), 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
		close(txSock);
		close(sock);
		return 1;
	}

	struct timespec deadline;
	clock_gettime(CLOCK_MONOTONIC, &deadline);
	deadline.tv_sec += timeoutMs / 1000;
	deadline.tv_nsec += (long)(timeoutMs % 1000) * 1000000L;
	if (deadline.tv_nsec >= 1000000000L) {
		deadline.tv_sec++;
		deadline.tv_nsec -= 1000000000L;
	}

	int result = 1;
	unsigned char buf[1024];
	for (;;) {
		struct timespec now;
		clock_gettime(CLOCK_MONOTONIC, &now);
		long remainMs = (deadline.tv_sec - now.tv_sec) * 1000 + (deadline.tv_nsec - now.tv_nsec) / 1000000L;
		if (remainMs <= 0)
			break;
		struct timeval tv;
		tv.tv_sec = remainMs / 1000;
		tv.tv_usec = (remainMs % 1000) * 1000;
		setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

		ssize_t n = recv(sock, buf, sizeof(buf), 0);
		if (n < 20)
			continue;
		int ihl = (buf[0] & 0x0F) * 4;
		if (n < ihl + 8)
			continue;
		unsigned char rtype = buf[ihl];
		unsigned short rid, rseq;
		memcpy(&rid, buf + ihl + 4, 2);
		memcpy(&rseq, buf + ihl + 6, 2);
		rid = ntohs(rid);
		rseq = ntohs(rseq);
		if (rtype == 0 && rid == pid && rseq == seq) {
			result = 0;
			break;
		}
	}
	close(txSock);
	close(sock);
	return result;
}

/* Resolve host via getaddrinfo (AF_INET). Returns 0 if resolved, 1 otherwise. */
static int doResolve(const char *host)
{
	struct addrinfo hints, *res = NULL;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	int rc = getaddrinfo(host, NULL, &hints, &res);
	if (res)
		freeaddrinfo(res);
	return (rc == 0) ? 0 : 1;
}

/* ============================================================
 * NETSCAN – active TCP connect-scan for host/service discovery. Replaces
 * the earlier passive ARP/NDP neighbor-table snapshot approach, which only
 * ever listed hosts this box had already exchanged link-layer traffic
 * with - close to empty on a quiet LAN. This actively probes every host
 * address in a given range against a small port list and writes the
 * result to /var/run/netscan.
 *
 * Two callers, both serialized via g_netscan_mutex (see declaration
 * above) since they'd otherwise race on the static buffers
 * below:
 *   - CMD_NETSCAN (processMessage() below) - caller-specified range/ports,
 *     runs on its own probe thread (see probeThread() in main.c), so it
 *     blocks only the requesting client for the scan's duration, same as
 *     doPing()'s 2s block - fine since the scan itself is bounded, see below.
 *   - nm_run_autoscan() - unattended, fixed SMB/NFS ports, run twice 3s
 *     apart once at monitor_thread() startup, in that thread (so it never
 *     blocks the daemon.socket accept loop, which lives in main()).
 *
 * Non-blocking connect()+poll() over a rate-paced sliding window (see
 * NETSCAN_DISPATCH_US) keeps a dead/unused IP (no ARP reply, connect()
 * would otherwise hang) from costing more than NETSCAN_TIMEOUT_MS, and
 * caps the outgoing SYN rate so a full /24 doesn't look like a SYN flood
 * to the LAN's own router/switch - a full /24 across a handful of ports
 * finishes in low single-digit seconds even against an all-dead subnet.
 *
 * Hosts that answer to a multicast request are probed as well (see
 * nm_discover()). This finds hosts by IPv6 and outside of the scanned range.
 *
 * Each unique open host is additionally reverse-DNS-resolved (PTR query).
 * This is a minimal hand-rolled UDP DNS client, not getnameinfo()/
 * gethostbyaddr(): those block on the system resolver with no
 * caller-controllable timeout (several seconds per host on an unreachable
 * or non-responding nameserver), which would defeat the point of bounding
 * the scan at all. Bounded by DNS_TIMEOUT_MS via poll(), up to
 * NM_MAX_NAMESERVERS from /etc/resolv.conf, one UDP datagram and one wait
 * each. A nameserver that keeps not answering is skipped for the rest of the
 * scan.
 * ============================================================ */

#define NETSCAN_PATH        "/var/run/netscan"
#define NETSCAN_TMP         "/var/run/netscan.tmp"
#define NETSCAN_MIN_PREFIX  20    /* largest network that is scanned completely, takes about 66s with two ports */
#define NETSCAN_MAX_HOSTS   5120  /* a complete /20 plus up to 1024 hosts from the ARP table */
#define NETSCAN_MAX_PORTS   8
#define NETSCAN_BATCH       128   /* concurrency cap: max simultaneously in-flight connects.
                                    * Not the lever for pacing (see NETSCAN_DISPATCH_US) - just
                                    * bounds the pfds[]/inflight[] arrays. Steady-state in-flight
                                    * count is roughly dispatch-rate x NETSCAN_TIMEOUT_MS, so this
                                    * just needs headroom above that. */
#define NETSCAN_DISPATCH_US 8000  /* minimum gap between successive connect() dispatches, ~125/s.
                                    * Firing the whole subnet's worth of SYNs back to back (even
                                    * in modest-sized batches) was observed to make unrelated UDP
                                    * traffic (a DNS query to the router) time out mid-scan - a
                                    * home router's SYN-flood/rate-limit protection tripping and
                                    * collaterally dropping this box's other traffic, not a local
                                    * resource limit (fd/ARP counters stayed clean). Pacing the
                                    * outgoing rate instead of just capping concurrency is what
                                    * actually avoids that. */
#define NETSCAN_TIMEOUT_MS  400   /* per slot, measured from its own dispatch time */
#define NETSCAN_MAX_OPEN    256   /* result buffer cap */
#define DISCOVER_MS         2000  /* how long to wait for answers to the multicast requests */
#define DISCOVER_RESEND_MS  700
#define DISCOVER_MAX_HOSTS  256
#define DISCOVER_MAX_SOURCES 4    /* own IPv6 addresses used to send from */
#define WSD_PORT            3702
#define WSD_TIMEOUT_MS      500   /* per step when asking a host for its name */
#define DNS_TIMEOUT_MS      300   /* per host, reverse PTR lookup */
#define DNS_NAME_MAX        256
#define NM_MAX_NAMESERVERS  3
#define DNS_MAX_V6          8     /* IPv6 addresses taken from one answer */
#define DNS_MAX_FAILURES    3     /* a nameserver is not asked again during a scan after this many timeouts in a row */

/* IPv4 addresses are kept as IPv4-mapped IPv6 addresses, port is an index
 * into the port list. */
typedef struct {
	struct in6_addr addr;
	int port;
	int fd;
	struct timespec deadline;
} nm_scan_inflight_t;

/* Diagnostic counters for a full nm_netscan_core() run, logged only when
 * verbose - lets a scan that comes back with far fewer open hosts than
 * expected (see netscan-only-finds-one-host reports) be told apart from a
 * genuinely quiet network: socketFail/connectImmediateFail happen before a
 * slot is ever queued (fd exhaustion, routing), while connectRefused/
 * pollTimeout happen after (host actively refused vs. never answered before
 * its own NETSCAN_TIMEOUT_MS deadline). */
typedef struct {
	int socketFail;            /* socket() < 0 */
	int connectImmediateFail;  /* connect() failed synchronously, not EINPROGRESS */
	int connectRefused;        /* connect() completed with SO_ERROR != 0 */
	int pollTimeout;           /* slot never got a poll revent before its own deadline */
} nm_scan_stats_t;

/* a < b -> negative, a == b -> 0, a > b -> positive. */
static long nm_ts_cmp(struct timespec a, struct timespec b)
{
	if (a.tv_sec != b.tv_sec)
		return a.tv_sec - b.tv_sec;
	return a.tv_nsec - b.tv_nsec;
}

static struct timespec nm_ts_add_ms(struct timespec t, long ms)
{
	t.tv_sec += ms / 1000;
	t.tv_nsec += (ms % 1000) * 1000000L;
	if (t.tv_nsec >= 1000000000L) { t.tv_sec++; t.tv_nsec -= 1000000000L; }
	return t;
}

/* Decodes a (possibly compressed) DNS name starting at pkt[offset] into
 * out (dot-separated, NUL-terminated). Returns the number of bytes the
 * name occupied in the original stream starting at offset (2 if it was
 * just a compression pointer), or -1 on a malformed/out-of-bounds name. */
static int nm_dns_read_name(const unsigned char *pkt, int pktlen, int offset, char *out, int outsz)
{
	int outlen = 0;
	int pos = offset;
	int consumed = -1;
	int jumps = 0;

	while (pos < pktlen) {
		int len = pkt[pos];
		if (len == 0) {
			pos++;
			if (consumed < 0) consumed = pos - offset;
			break;
		}
		if ((len & 0xC0) == 0xC0) {
			if (pos + 1 >= pktlen) return -1;
			if (consumed < 0) consumed = pos - offset + 2;
			if (++jumps > 20) return -1; /* guard against pointer loops */
			pos = ((len & 0x3F) << 8) | pkt[pos + 1];
			continue;
		}
		pos++;
		if (pos + len > pktlen || outlen + len + 1 >= outsz)
			return -1;
		if (outlen > 0)
			out[outlen++] = '.';
		memcpy(out + outlen, pkt + pos, len);
		outlen += len;
		pos += len;
	}
	out[outlen] = '\0';
	return consumed;
}

/* A PTR response can come from any nameserver reachable on the LAN,
 * including a spoofed/malicious one - the name it returns is untrusted
 * input that ends up embedded verbatim in a JSON file. Replace anything
 * outside the standard hostname charset so it can't be broken/injected
 * into by a crafted reply. */
static void nm_sanitize_hostname(char *s)
{
	for (; *s; s++) {
		char c = *s;
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'))
			*s = '_';
	}
}

static bool nm_is_v4(const struct in6_addr *a)
{
	return IN6_IS_ADDR_V4MAPPED(a);
}

/* ip is in host order. */
static struct in6_addr nm_map_v4(uint32_t ip)
{
	struct in6_addr a;
	memset(&a, 0, sizeof(a));
	a.s6_addr[10] = a.s6_addr[11] = 0xFF;
	ip = htonl(ip);
	memcpy(&a.s6_addr[12], &ip, 4);
	return a;
}

static uint32_t nm_get_v4(const struct in6_addr *a)
{
	uint32_t ip;
	memcpy(&ip, &a->s6_addr[12], 4);
	return ntohl(ip);
}

/* Formats an address. Static buffer - only safe under g_netscan_mutex, same
 * as the code that calls it. */
static const char *nm_addr_to_str(const struct in6_addr *a)
{
	static char buf[INET6_ADDRSTRLEN];
	if (nm_is_v4(a))
		inet_ntop(AF_INET, &a->s6_addr[12], buf, sizeof(buf));
	else
		inet_ntop(AF_INET6, a, buf, sizeof(buf));
	return buf;
}

/* Link-local addresses (fe80::/10, 169.254.0.0/16) can't be used for a mount
 * that is meant to last. */
static bool nm_is_usable(const struct in6_addr *a)
{
	if (nm_is_v4(a)) {
		uint32_t ip = nm_get_v4(a);
		return (ip >> 16) != 0xA9FE && (ip >> 24) != 127 && ip != 0 && (ip >> 28) < 0xE;
	}
	return !IN6_IS_ADDR_LINKLOCAL(a) && !IN6_IS_ADDR_LOOPBACK(a) && !IN6_IS_ADDR_UNSPECIFIED(a) && !IN6_IS_ADDR_MULTICAST(a);
}

static socklen_t nm_to_sockaddr(const struct in6_addr *a, uint16_t port, struct sockaddr_storage *ss)
{
	memset(ss, 0, sizeof(*ss));
	if (nm_is_v4(a)) {
		struct sockaddr_in *sin = (struct sockaddr_in *)ss;
		sin->sin_family = AF_INET;
		sin->sin_port = htons(port);
		memcpy(&sin->sin_addr, &a->s6_addr[12], 4);
		return sizeof(*sin);
	}
	struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
	sin6->sin6_family = AF_INET6;
	sin6->sin6_port = htons(port);
	sin6->sin6_addr = *a;
	return sizeof(*sin6);
}

/* RFC1918 addresses have no real public reverse delegation, yet many ISP
 * resolvers answer any unknown PTR query with a synthesized name instead of
 * NXDOMAIN - typically "<ip-with-dashes>.<something>.<isp-domain>", e.g.
 * "192-168-2-102.r.airtelkenya.com" for 192.168.2.102. Treat a PTR result
 * that literally embeds the queried IP (dotted octets, dash-joined, either
 * order) as such a catch-all rather than a real local hostname. */
static int nm_looks_like_isp_wildcard(const char *name, const struct in6_addr *addr)
{
	const unsigned char *b = addr->s6_addr;
	char forward[20], reversed[20];
	if (!nm_is_v4(addr)) {   /* the last group is enough there */
		snprintf(forward, sizeof(forward), "%x", b[14] << 8 | b[15]);
		return strlen(forward) > 2 && strcasestr(name, forward) != NULL;
	}
	snprintf(forward, sizeof(forward), "%u-%u-%u-%u", b[12], b[13], b[14], b[15]);
	snprintf(reversed, sizeof(reversed), "%u-%u-%u-%u", b[15], b[14], b[13], b[12]);
	return strstr(name, forward) != NULL || strstr(name, reversed) != NULL;
}

typedef struct {
	struct sockaddr_storage addr;
	socklen_t len;
	char ip[64];
	int failures;   /* in a row, see DNS_MAX_FAILURES */
} nm_nameserver_t;

static nm_nameserver_t g_nameservers[NM_MAX_NAMESERVERS];
static int g_nameserver_count = 0;

/* Reads the IPv4 and IPv6 nameservers from /etc/resolv.conf. Caller must
 * hold g_netscan_mutex. */
static void nm_load_nameservers(void)
{
	g_nameserver_count = 0;
	FILE *f = fopen("/etc/resolv.conf", "r");
	if (!f)
		return;
	char line[256];
	while (fgets(line, sizeof(line), f) && g_nameserver_count < NM_MAX_NAMESERVERS) {
		nm_nameserver_t *ns = &g_nameservers[g_nameserver_count];
		if (sscanf(line, "nameserver %63s", ns->ip) != 1)
			continue;
		struct addrinfo hints, *res = NULL;
		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_UNSPEC;
		hints.ai_socktype = SOCK_DGRAM;
		hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
		if (getaddrinfo(ns->ip, "53", &hints, &res) != 0) {   /* also handles fe80::1%eth0 */
			if (verbose) LOG("dns: nameserver '%s' is not a valid address, skipping\n", ns->ip);
			continue;
		}
		memcpy(&ns->addr, res->ai_addr, res->ai_addrlen);
		ns->len = res->ai_addrlen;
		ns->failures = 0;
		freeaddrinfo(res);
		g_nameserver_count++;
	}
	fclose(f);
	if (verbose && g_nameserver_count == 0) LOG("dns: no nameserver in /etc/resolv.conf\n");
}

/* Sends the query to the first nameserver that answers. Returns the length
 * of the response or -1. */
static ssize_t nm_dns_query(const char *name, const unsigned char *q, int qlen, unsigned char *resp, size_t respsz)
{
	for (int i = 0; i < g_nameserver_count; i++) {
		nm_nameserver_t *ns = &g_nameservers[i];
		if (ns->failures >= DNS_MAX_FAILURES)
			continue;
		int fd = socket(ns->addr.ss_family, SOCK_DGRAM, 0);
		if (fd < 0) {
			if (verbose) LOG("dns: socket: %s\n", strerror(errno));
			ns->failures = DNS_MAX_FAILURES;
			continue;
		}
		/* connect() makes the kernel drop answers from anyone else */
		if (connect(fd, (struct sockaddr *)&ns->addr, ns->len) < 0 || send(fd, q, qlen, 0) < 0) {
			if (verbose) LOG("dns: send to %s: %s\n", ns->ip, strerror(errno));
			ns->failures = DNS_MAX_FAILURES;
			close(fd);
			continue;
		}
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		int pr = poll(&pfd, 1, DNS_TIMEOUT_MS);
		ssize_t rlen = pr > 0 ? recv(fd, resp, respsz, 0) : -1;
		close(fd);
		if (rlen >= 0) {
			ns->failures = 0;
			return rlen;
		}
		if (verbose) LOG("dns: %s query to %s %s\n", name, ns->ip,
			pr == 0 ? "timed out" : strerror(errno));
		ns->failures++;
	}
	return -1;
}

/* Appends the query for name (dot-separated) and sends it. Returns the length
 * of a successful response or -1, *answers is the number of answers and *pos
 * the offset of the first one. */
static ssize_t nm_dns_ask(const char *name, uint16_t type, unsigned char *resp, size_t respsz, int *answers, int *pos)
{
	static unsigned short qid = 0;
	unsigned char q[12 + DNS_NAME_MAX + 6];
	int qlen = 0;

	if (qid == 0)
		qid = (unsigned short)getpid();
	qid++;
	q[qlen++] = qid >> 8; q[qlen++] = qid & 0xFF;
	q[qlen++] = 0x01; q[qlen++] = 0x00; /* flags: recursion desired */
	q[qlen++] = 0x00; q[qlen++] = 0x01; /* QDCOUNT = 1 */
	memset(q + qlen, 0, 6); qlen += 6;  /* ANCOUNT, NSCOUNT, ARCOUNT */
	for (const char *p = name; *p; ) {
		size_t len = strcspn(p, ".");
		if (len == 0 || len > 63 || qlen + 1 + len > 12 + DNS_NAME_MAX)
			return -1;
		q[qlen++] = (unsigned char)len;
		memcpy(q + qlen, p, len);
		qlen += len;
		p += len;
		if (*p == '.')
			p++;
	}
	q[qlen++] = 0x00;                                       /* end of QNAME */
	q[qlen++] = 0x00; q[qlen++] = (unsigned char)type;      /* QTYPE */
	q[qlen++] = 0x00; q[qlen++] = 0x01;                     /* QCLASS = IN */

	ssize_t rlen = nm_dns_query(name, q, qlen, resp, respsz);
	if (rlen < 12) {
		if (verbose && rlen >= 0) LOG("dns: %s recv too short (%zd bytes)\n", name, rlen);
		return -1;
	}
	unsigned short rid = (unsigned short)((resp[0] << 8) | resp[1]);
	int rcode = resp[3] & 0x0F;
	*answers = (resp[6] << 8) | resp[7];
	if (rid != qid || rcode != 0 || *answers == 0) {
		if (verbose) LOG("dns: %s qid=%s rcode=%d ancount=%d\n", name,
			rid != qid ? "mismatch" : "ok", rcode, *answers);
		return -1;
	}
	char skip[DNS_NAME_MAX];
	int n = nm_dns_read_name(resp, (int)rlen, 12, skip, sizeof(skip));
	if (n < 0)
		return -1;
	*pos = 12 + n + 4; /* + QTYPE/QCLASS */
	return rlen;
}

/* Moves *pos behind the next answer. Returns its type or -1, *data is the
 * offset of its data and *len the length of that. */
static int nm_dns_next_answer(const unsigned char *resp, int rlen, int *pos, int *data, int *len)
{
	char skip[DNS_NAME_MAX];
	int n = *pos < rlen ? nm_dns_read_name(resp, rlen, *pos, skip, sizeof(skip)) : -1;
	if (n < 0 || *pos + n + 10 > rlen)
		return -1;
	*pos += n;
	int type = (resp[*pos] << 8) | resp[*pos + 1];
	*len = (resp[*pos + 8] << 8) | resp[*pos + 9];
	*data = *pos + 10;
	*pos = *data + *len;
	return *pos <= rlen ? type : -1;
}

/* Reverse-resolves an address to a hostname via a PTR query. Leaves
 * out[0] = '\0' on any failure. */
static void nm_dns_reverse_lookup(const struct in6_addr *addr, char *out, size_t outsz)
{
	const unsigned char *b = addr->s6_addr;
	unsigned char resp[512];
	char query[80];
	int answers, pos, data, len, type, n = 0;

	out[0] = '\0';
	if (nm_is_v4(addr)) {
		snprintf(query, sizeof(query), "%u.%u.%u.%u.in-addr.arpa", b[15], b[14], b[13], b[12]);
	} else {
		for (int i = 15; i >= 0; i--)
			n += snprintf(query + n, sizeof(query) - n, "%x.%x.", b[i] & 0xF, b[i] >> 4);
		snprintf(query + n, sizeof(query) - n, "ip6.arpa");
	}
	ssize_t rlen = nm_dns_ask(query, 12, resp, sizeof(resp), &answers, &pos);
	while (rlen > 0 && answers-- > 0 && (type = nm_dns_next_answer(resp, (int)rlen, &pos, &data, &len)) >= 0) {
		if (type != 12)
			continue;
		char name[DNS_NAME_MAX];
		int nn = nm_dns_read_name(resp, (int)rlen, data, name, sizeof(name));
		if (nn > 0 && nm_looks_like_isp_wildcard(name, addr)) {
			if (verbose) LOG("dns: %s PTR '%s' looks like ISP wildcard, discarding\n", query, name);
		} else if (nn > 0) {
			nm_sanitize_hostname(name);
			snprintf(out, outsz, "%s", name);
			if (verbose) LOG("dns: %s -> '%s'\n", query, out);
		} else if (verbose) {
			LOG("dns: %s PTR record present but name parse failed\n", query);
		}
		return;
	}
}

/* Asks for the IPv6 addresses of a name. Returns the number of addresses. */
static int nm_dns_lookup_v6(const char *name, struct in6_addr *out, int max)
{
	unsigned char resp[1024];
	int answers, pos, data, len, type, count = 0;
	ssize_t rlen = nm_dns_ask(name, 28, resp, sizeof(resp), &answers, &pos);
	while (rlen > 0 && answers-- > 0 && count < max && (type = nm_dns_next_answer(resp, (int)rlen, &pos, &data, &len)) >= 0) {
		if (type != 28 || len != 16)
			continue;
		memcpy(&out[count], resp + data, 16);
		if (nm_is_usable(&out[count]))
			count++;
	}
	return count;
}

#define NM_MAX_OWN_ADDRS 32

/* Fills out[] with every address currently assigned to this box, across all
 * interfaces - a box can have more than one (LAN + WiFi, an alias, ...), so a
 * single caller-supplied address isn't enough to reliably exclude ourselves
 * from a scan. Returns the count written (capped at max). */
static int nm_get_own_addrs(struct in6_addr *out, int max)
{
	struct ifaddrs *ifaddr = NULL;
	if (getifaddrs(&ifaddr) != 0)
		return 0;
	int count = 0;
	for (struct ifaddrs *ifa = ifaddr; ifa && count < max; ifa = ifa->ifa_next) {
		if (!ifa->ifa_addr)
			continue;
		if (ifa->ifa_addr->sa_family == AF_INET)
			out[count++] = nm_map_v4(ntohl(((struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr));
		else if (ifa->ifa_addr->sa_family == AF_INET6)
			out[count++] = ((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr;
	}
	freeifaddrs(ifaddr);
	return count;
}

/* ============================================================
 * Multicast discovery. Works for networks of any size, including the /64 of
 * IPv6 that can't be scanned:
 *   - WS-Discovery is answered by Windows, wsdd/wsdd2 on Linux and most NAS.
 *     The type of the device is not evaluated, the port check decides.
 *   - An ICMPv6 echo request to all nodes makes the neighbors known. They
 *     answer with an address of the same scope as the one asked from, so it
 *     is sent from our unique local and global addresses.
 * ============================================================ */

typedef struct {
	struct in6_addr addr;
	char uuid[64];    /* endpoint address of WS-Discovery, "" if unknown */
	char xaddr[160];  /* URL of its metadata, "" if unknown */
} nm_found_t;

/* Copies the text between the end of the tag that follows after and ends in
 * tag, and the next '<'. Good enough for the few fields needed here. */
static void nm_xml_text(const char *xml, const char *after, const char *tag, char *out, size_t outsz)
{
	out[0] = '\0';
	const char *p = after ? strstr(xml, after) : xml;
	if (p)
		p = strstr(p, tag);
	if (!p)
		return;
	p += strlen(tag);
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	size_t len = strcspn(p, "< \t\r\n");
	if (len >= outsz)
		return;
	memcpy(out, p, len);
	out[len] = '\0';
}

/* wsdd2 looks for the literal prefix "wsa:", so don't change it. */
static int nm_wsd_message(char *out, size_t outsz, const char *to, const char *action, const char *header, const char *body)
{
	char uuid[37] = "00000000-0000-4000-8000-000000000000";
	FILE *f = fopen("/proc/sys/kernel/random/uuid", "r");
	if (f) {
		if (fscanf(f, "%36s", uuid) != 1)
			uuid[0] = '0';
		fclose(f);
	}
	return snprintf(out, outsz,
		"<?xml version=\"1.0\" encoding=\"utf-8\"?>"
		"<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
		" xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
		" xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\""
		" xmlns:wsdp=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\">"
		"<soap:Header><wsa:To>%s</wsa:To><wsa:Action>%s</wsa:Action>"
		"<wsa:MessageID>urn:uuid:%s</wsa:MessageID>%s</soap:Header>"
		"<soap:Body>%s</soap:Body></soap:Envelope>", to, action, uuid, header, body);
}

static nm_found_t *nm_add_found(nm_found_t *found, int *count, const struct in6_addr *addr)
{
	for (int i = 0; i < *count; i++)
		if (IN6_ARE_ADDR_EQUAL(&found[i].addr, addr))
			return &found[i];
	if (*count >= DISCOVER_MAX_HOSTS || !nm_is_usable(addr))
		return NULL;
	nm_found_t *e = &found[(*count)++];
	memset(e, 0, sizeof(*e));
	e->addr = *addr;
	return e;
}

/* Sends the multicast requests on the interface that owns ip (host order) and
 * collects the answers. Returns the number of entries in found[]. */
static int nm_discover(uint32_t ip, nm_found_t *found)
{
	struct pollfd pfds[1 + 2 * DISCOVER_MAX_SOURCES];
	bool isIcmp[1 + 2 * DISCOVER_MAX_SOURCES];
	int n = 0, count = 0;
	char ifname[IFNAMSIZ] = {0};
	struct ifaddrs *ifaddr = NULL;

	if (getifaddrs(&ifaddr) != 0)
		return 0;
	for (struct ifaddrs *ifa = ifaddr; ifa; ifa = ifa->ifa_next)
		if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_INET && ntohl(((struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr) == ip)
			snprintf(ifname, sizeof(ifname), "%.*s", IFNAMSIZ - 1, ifa->ifa_name);
	unsigned int ifindex = ifname[0] ? if_nametoindex(ifname) : 0;
	if (ifindex == 0) {
		freeifaddrs(ifaddr);
		return 0;
	}

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd >= 0) {
		struct in_addr src = { .s_addr = htonl(ip) };
		setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &src, sizeof(src));
		pfds[n] = (struct pollfd){ .fd = fd, .events = POLLIN };
		isIcmp[n++] = false;
	}
	for (struct ifaddrs *ifa = ifaddr; ifa && n + 2 <= (int)(sizeof(pfds) / sizeof(pfds[0])); ifa = ifa->ifa_next) {
		if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET6 || strcmp(ifa->ifa_name, ifname) != 0)
			continue;
		struct sockaddr_in6 src = *(struct sockaddr_in6 *)ifa->ifa_addr;
		if (!nm_is_usable(&src.sin6_addr))
			continue;
		for (int icmp = 0; icmp <= 1; icmp++) {
			fd = icmp ? socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6) : socket(AF_INET6, SOCK_DGRAM, 0);
			if (fd < 0)
				continue;
			setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &ifindex, sizeof(ifindex));
			if (icmp) {
				struct icmp6_filter filter;
				ICMP6_FILTER_SETBLOCKALL(&filter);
				ICMP6_FILTER_SETPASS(ICMP6_ECHO_REPLY, &filter);
				setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &filter, sizeof(filter));
			}
			if (bind(fd, (struct sockaddr *)&src, sizeof(src)) < 0) {   /* e.g. still tentative */
				close(fd);
				continue;
			}
			pfds[n] = (struct pollfd){ .fd = fd, .events = POLLIN };
			isIcmp[n++] = icmp;
		}
	}
	freeifaddrs(ifaddr);

	struct sockaddr_in dst4 = { .sin_family = AF_INET, .sin_port = htons(WSD_PORT) };
	struct sockaddr_in6 dst6 = { .sin6_family = AF_INET6, .sin6_port = htons(WSD_PORT), .sin6_scope_id = ifindex };
	struct sockaddr_in6 all6 = { .sin6_family = AF_INET6, .sin6_scope_id = ifindex };
	inet_pton(AF_INET, "239.255.255.250", &dst4.sin_addr);
	inet_pton(AF_INET6, "ff02::c", &dst6.sin6_addr);
	inet_pton(AF_INET6, "ff02::1", &all6.sin6_addr);
	uint16_t echoId = htons((uint16_t)getpid());
	char probe[1024];
	/* wsdd 1.x only answers if there is a type */
	int probeLen = nm_wsd_message(probe, sizeof(probe), "urn:schemas-xmlsoap-org:ws:2005:04:discovery",
		"http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe", "", "<wsd:Probe><wsd:Types>wsdp:Device</wsd:Types></wsd:Probe>");

	struct timespec start, now;
	clock_gettime(CLOCK_MONOTONIC, &start);
	for (int round = 0; round < 2; round++) {
		for (int i = 0; i < n; i++) {
			struct sockaddr_storage own;
			socklen_t len = sizeof(own);
			if (getsockname(pfds[i].fd, (struct sockaddr *)&own, &len) < 0)
				continue;
			if (isIcmp[i]) {
				struct icmp6_hdr echo;
				memset(&echo, 0, sizeof(echo));
				echo.icmp6_type = ICMP6_ECHO_REQUEST;   /* the kernel fills in the checksum */
				echo.icmp6_id = echoId;
				echo.icmp6_seq = htons(round);
				sendto(pfds[i].fd, &echo, sizeof(echo), 0, (struct sockaddr *)&all6, sizeof(all6));
			} else if (own.ss_family == AF_INET6) {
				sendto(pfds[i].fd, probe, probeLen, 0, (struct sockaddr *)&dst6, sizeof(dst6));
			} else {
				sendto(pfds[i].fd, probe, probeLen, 0, (struct sockaddr *)&dst4, sizeof(dst4));
			}
		}
		struct timespec end = nm_ts_add_ms(start, round == 0 ? DISCOVER_RESEND_MS : DISCOVER_MS);
		while (clock_gettime(CLOCK_MONOTONIC, &now) == 0 && nm_ts_cmp(now, end) < 0) {
			long ms = (end.tv_sec - now.tv_sec) * 1000 + (end.tv_nsec - now.tv_nsec) / 1000000L + 1;
			if (poll(pfds, n, (int)ms) <= 0)
				continue;
			for (int i = 0; i < n; i++) {
				if (!(pfds[i].revents & POLLIN))
					continue;
				static char buf[8192];
				struct sockaddr_storage from;
				socklen_t len = sizeof(from);
				ssize_t got = recvfrom(pfds[i].fd, buf, sizeof(buf) - 1, 0, (struct sockaddr *)&from, &len);
				if (got <= 0)
					continue;
				buf[got] = '\0';
				struct in6_addr addr = from.ss_family == AF_INET6 ? ((struct sockaddr_in6 *)&from)->sin6_addr
					: nm_map_v4(ntohl(((struct sockaddr_in *)&from)->sin_addr.s_addr));
				if (isIcmp[i]) {
					if (got >= (ssize_t)sizeof(struct icmp6_hdr) && ((struct icmp6_hdr *)buf)->icmp6_id == echoId)
						nm_add_found(found, &count, &addr);
				} else if (strstr(buf, "ProbeMatches")) {
					nm_found_t *e = nm_add_found(found, &count, &addr);
					if (e) {
						nm_xml_text(buf, "EndpointReference>", "Address>", e->uuid, sizeof(e->uuid));
						nm_xml_text(buf, NULL, "XAddrs>", e->xaddr, sizeof(e->xaddr));
					}
				}
			}
		}
	}
	for (int i = 0; i < n; i++)
		close(pfds[i].fd);
	return count;
}

/* Asks a host found by WS-Discovery for its name. Only the port and the path
 * of the URL are used, the connection always goes to the host that answered. */
static void nm_wsd_get_name(const nm_found_t *f, char *out, size_t outsz)
{
	char authority[80], path[100];
	int port = 80;

	out[0] = '\0';
	if (sscanf(f->xaddr, "http://%79[^/]%99s", authority, path) != 2)
		return;
	char *colon = strrchr(authority, ':');
	if (colon && strchr(colon, ']') == NULL)
		port = atoi(colon + 1);
	if (port <= 0 || port > 65535)
		return;

	struct sockaddr_storage ss;
	socklen_t len = nm_to_sockaddr(&f->addr, (uint16_t)port, &ss);
	int fd = socket(ss.ss_family, SOCK_STREAM, 0);
	if (fd < 0)
		return;
	struct timeval tv = { WSD_TIMEOUT_MS / 1000, (WSD_TIMEOUT_MS % 1000) * 1000 };
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));   /* also limits connect() */
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	char body[1400], request[1800];
	static char resp[16384];
	int bodyLen = nm_wsd_message(body, sizeof(body), f->uuid, "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get",
		"<wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>", "");
	int reqLen = snprintf(request, sizeof(request), "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/soap+xml\r\n"
		"User-Agent: wsd\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", path, authority, bodyLen, body);
	size_t used = 0;
	if (reqLen < (int)sizeof(request) && connect(fd, (struct sockaddr *)&ss, len) == 0 && send(fd, request, reqLen, MSG_NOSIGNAL) == reqLen) {
		ssize_t got;
		while (used < sizeof(resp) - 1 && (got = recv(fd, resp + used, sizeof(resp) - 1 - used, 0)) > 0) {
			used += got;
			resp[used] = '\0';
			if (strstr(resp, "Envelope>"))   /* the closing tag, the opening one has attributes */
				break;
		}
	}
	close(fd);
	if (used == 0)
		return;
	nm_xml_text(resp, NULL, ":Computer>", out, outsz);   /* "NAME/Workgroup:X" or "NAME\Domain:X" */
	out[strcspn(out, "/\\")] = '\0';
	nm_sanitize_hostname(out);
}

/* Collects the addresses to scan. Up to NETSCAN_MIN_PREFIX that is the whole
 * network. Scanning anything larger would take too long, so there it is the
 * part of that size around ip plus all hosts that are in the ARP table.
 * Returns the number of addresses. */
static int nm_collect_scan_hosts(uint32_t ip, int prefix, uint32_t *hosts, int maxHosts)
{
	uint32_t mask = ~0u << (32 - prefix);
	uint32_t network = ip & mask;
	uint32_t broadcast = network | ~mask;
	uint32_t first = network + 1;
	uint32_t last = broadcast - 1;
	int count = 0;

	if (prefix < NETSCAN_MIN_PREFIX) {
		uint32_t nearMask = ~0u << (32 - NETSCAN_MIN_PREFIX);
		uint32_t near = ip & nearMask;
		if (near > first)
			first = near;
		if ((near | ~nearMask) < last)
			last = near | ~nearMask;
	}
	for (uint32_t h = first; h <= last && count < maxHosts; h++)
		hosts[count++] = h;
	if (prefix >= NETSCAN_MIN_PREFIX)
		return count;

	FILE *f = fopen("/proc/net/arp", "r");
	if (!f)
		return count;
	char line[256];
	while (fgets(line, sizeof(line), f) && count < maxHosts) {
		char addr[INET_ADDRSTRLEN];
		unsigned int flags;
		struct in_addr a;
		if (sscanf(line, "%15s %*x %x", addr, &flags) != 2 || !(flags & 0x2) || inet_pton(AF_INET, addr, &a) != 1)
			continue;   /* header or incomplete entry */
		uint32_t h = ntohl(a.s_addr);
		if (h > network && h < broadcast && (h < first || h > last))
			hosts[count++] = h;
	}
	fclose(f);
	return count;
}

/* A host address with at least one open port. */
typedef struct {
	struct in6_addr addr;
	unsigned int ports;       /* bit mask of the open ports */
	unsigned char mac[6];
	bool hasMac;
	const nm_found_t *found;  /* what the discovery knows about it, or NULL */
	int device;               /* index of the IPv4 address of the same device, or -1 */
	char name[DNS_NAME_MAX];
} nm_scan_host_t;

/* Fills in the MAC addresses from the neighbor tables of the kernel. */
static void nm_read_macs(nm_scan_host_t *hosts, int count)
{
	int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	if (fd < 0)
		return;
	struct timeval tv = { 1, 0 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	struct { struct nlmsghdr nh; struct ndmsg nd; } req;
	memset(&req, 0, sizeof(req));
	req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req.nh.nlmsg_type = RTM_GETNEIGH;
	req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.nd.ndm_family = AF_UNSPEC;
	bool done = send(fd, &req, req.nh.nlmsg_len, 0) < 0;
	static char buf[32768] __attribute__((aligned(NLMSG_ALIGNTO)));
	while (!done) {
		ssize_t got = recv(fd, buf, sizeof(buf), 0);
		if (got <= 0)
			break;
		int len = (int)got;
		for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, len); nh = NLMSG_NEXT(nh, len)) {
			if (nh->nlmsg_type == NLMSG_DONE || nh->nlmsg_type == NLMSG_ERROR) {
				done = true;
				break;
			}
			if (nh->nlmsg_type != RTM_NEWNEIGH)
				continue;
			struct ndmsg *nd = NLMSG_DATA(nh);
			struct in6_addr addr;
			const unsigned char *mac = NULL;
			bool hasAddr = false;
			int alen = nh->nlmsg_len - NLMSG_LENGTH(sizeof(*nd));
			for (struct rtattr *a = (struct rtattr *)((char *)nd + NLMSG_ALIGN(sizeof(*nd))); RTA_OK(a, alen); a = RTA_NEXT(a, alen)) {
				if (a->rta_type == NDA_LLADDR && RTA_PAYLOAD(a) == 6) {
					mac = RTA_DATA(a);
				} else if (a->rta_type == NDA_DST && nd->ndm_family == AF_INET && RTA_PAYLOAD(a) == 4) {
					uint32_t ip;
					memcpy(&ip, RTA_DATA(a), 4);
					addr = nm_map_v4(ntohl(ip));
					hasAddr = true;
				} else if (a->rta_type == NDA_DST && nd->ndm_family == AF_INET6 && RTA_PAYLOAD(a) == 16) {
					memcpy(&addr, RTA_DATA(a), 16);
					hasAddr = true;
				}
			}
			for (int i = 0; mac && hasAddr && i < count; i++) {
				if (IN6_ARE_ADDR_EQUAL(&hosts[i].addr, &addr)) {
					memcpy(hosts[i].mac, mac, 6);
					hosts[i].hasMac = true;
				}
			}
		}
	}
	close(fd);
}

static bool nm_same_identity(const nm_scan_host_t *a, const nm_scan_host_t *b)
{
	if (a->found && b->found && a->found->uuid[0] && strcmp(a->found->uuid, b->found->uuid) == 0)
		return true;
	return a->name[0] && strcasecmp(a->name, b->name) == 0;
}

/* Finds the IPv4 address of the device that owns the IPv6 address v6. The MAC
 * address decides. If it is unknown, or belongs to several IPv4 addresses, the
 * WS-Discovery id or the name has to match as well: listing a device twice is
 * better than hiding one. */
static int nm_find_v4_host(const nm_scan_host_t *hosts, int count, const nm_scan_host_t *v6)
{
	int sameMac = 0, byMac = -1, byIdentity = -1;
	for (int i = 0; i < count; i++) {
		const nm_scan_host_t *h = &hosts[i];
		if (!nm_is_v4(&h->addr))
			continue;
		bool macKnown = h->hasMac && v6->hasMac;
		if (macKnown && memcmp(h->mac, v6->mac, 6) != 0)
			continue;
		if (macKnown) {
			sameMac++;
			byMac = i;
		}
		if (byIdentity < 0 && nm_same_identity(h, v6))
			byIdentity = i;
	}
	return sameMac == 1 ? byMac : byIdentity;
}

/* Unique local addresses stay the same when the provider assigns a new
 * prefix, those made from the MAC address when the privacy address changes. */
static int nm_rank_v6(const struct in6_addr *a)
{
	return ((a->s6_addr[0] & 0xFE) == 0xFC ? 2 : 0) + (a->s6_addr[11] == 0xFF && a->s6_addr[12] == 0xFE ? 1 : 0);
}

/* Best IPv6 address of a device with this port open, or -1. device is the
 * index of its IPv4 address. */
static int nm_best_v6(const nm_scan_host_t *hosts, int count, int device, int port)
{
	int best = -1;
	for (int i = 0; i < count; i++)
		if (hosts[i].device == device && !nm_is_v4(&hosts[i].addr) && (hosts[i].ports & (1u << port)) &&
		    (best < 0 || nm_rank_v6(&hosts[i].addr) > nm_rank_v6(&hosts[best].addr)))
			best = i;
	return best;
}

/* Adds an open port to the list of hosts. */
static void nm_add_open(nm_scan_host_t *open, int *count, const struct in6_addr *addr, int port)
{
	int i = 0;
	while (i < *count && !IN6_ARE_ADDR_EQUAL(&open[i].addr, addr))
		i++;
	if (i == NETSCAN_MAX_OPEN)
		return;
	if (i == *count) {
		memset(&open[i], 0, sizeof(open[i]));
		open[i].addr = *addr;
		open[i].device = -1;
		(*count)++;
	}
	open[i].ports |= 1u << port;
}

/* Tries to connect to ports[] of all hosts[] and adds the open ones to open[]. */
static void nm_connect_scan(const struct in6_addr *hosts, int hostCount, const uint16_t *ports, int portCount,
	nm_scan_host_t *open, int *count, nm_scan_stats_t *stats)
{
	struct in6_addr ownAddrs[NM_MAX_OWN_ADDRS];
	int ownAddrCount = nm_get_own_addrs(ownAddrs, NM_MAX_OWN_ADDRS);

	nm_scan_inflight_t inflight[NETSCAN_BATCH];
	int inflightCount = 0;

	int curHost = 0;
	int curPort = 0;
	bool exhausted = false;

	struct timespec nextDispatch;
	clock_gettime(CLOCK_MONOTONIC, &nextDispatch);   /* first dispatch is immediate */

	while (!exhausted || inflightCount > 0) {
		struct timespec now;
		clock_gettime(CLOCK_MONOTONIC, &now);

		/* Paced dispatch: at most one new connect per loop iteration, no
		 * sooner than NETSCAN_DISPATCH_US after the previous one, and only
		 * while there's concurrency headroom. */
		if (!exhausted && inflightCount < NETSCAN_BATCH && nm_ts_cmp(now, nextDispatch) >= 0) {
			const struct in6_addr *h = NULL;
			int pi = 0;
			bool got = false;
			while (curHost < hostCount) {
				bool isOwn = false;
				for (int oi = 0; oi < ownAddrCount; oi++) {
					if (IN6_ARE_ADDR_EQUAL(&ownAddrs[oi], &hosts[curHost])) { isOwn = true; break; }
				}
				if (isOwn || curPort >= portCount) {
					curHost++;
					curPort = 0;
					continue;
				}
				h = &hosts[curHost];
				pi = curPort;
				curPort++;
				got = true;
				break;
			}
			if (!got) {
				exhausted = true;
			} else {
				struct sockaddr_storage dst;
				socklen_t dstLen = nm_to_sockaddr(h, ports[pi], &dst);
				int fd = socket(dst.ss_family, SOCK_STREAM, 0);
				if (fd < 0) {
					stats->socketFail++;
				} else {
					int flags = fcntl(fd, F_GETFL, 0);
					fcntl(fd, F_SETFL, flags | O_NONBLOCK);

					int cr = connect(fd, (struct sockaddr *)&dst, dstLen);
					if (cr == 0) {
						/* connected instantly (rare, e.g. same box) */
						nm_add_open(open, count, h, pi);
						close(fd);
					} else if (errno != EINPROGRESS) {
						stats->connectImmediateFail++;
						close(fd);
					} else {
						nm_scan_inflight_t *slot = &inflight[inflightCount++];
						slot->addr = *h;
						slot->port = pi;
						slot->fd = fd;
						slot->deadline = nm_ts_add_ms(now, NETSCAN_TIMEOUT_MS);
					}
				}
				nextDispatch = nm_ts_add_ms(now, NETSCAN_DISPATCH_US / 1000);
			}
		}

		if (exhausted && inflightCount == 0)
			break;

		/* Wake up either for the next scheduled dispatch or for the
		 * earliest in-flight deadline, whichever comes first. */
		bool haveWake = false;
		struct timespec wake = now;
		if (!exhausted && inflightCount < NETSCAN_BATCH) {
			wake = nextDispatch;
			haveWake = true;
		}
		for (int i = 0; i < inflightCount; i++) {
			if (!haveWake || nm_ts_cmp(inflight[i].deadline, wake) < 0) {
				wake = inflight[i].deadline;
				haveWake = true;
			}
		}
		long waitMs = 0;
		if (haveWake) {
			waitMs = (wake.tv_sec - now.tv_sec) * 1000 + (wake.tv_nsec - now.tv_nsec) / 1000000L;
			if (waitMs < 0)
				waitMs = 0;
		}

		if (inflightCount > 0) {
			struct pollfd pfds[NETSCAN_BATCH];
			for (int i = 0; i < inflightCount; i++) {
				pfds[i].fd = inflight[i].fd;
				pfds[i].events = POLLOUT;
				pfds[i].revents = 0;
			}
			if (poll(pfds, inflightCount, (int)waitMs) > 0) {
				/* Iterate back-to-front: swap-remove only ever pulls from an
				 * index we've already visited (or ourselves), so pfds[j] for
				 * the not-yet-visited j < i always still matches inflight[j]
				 * as it was when poll() was called - going forward would let
				 * a swapped-in element inherit a stale, already-closed fd's
				 * pfds[] slot at the reused index. */
				for (int i = inflightCount - 1; i >= 0; i--) {
					if (pfds[i].revents == 0)
						continue;
					int err = 0;
					socklen_t elen = sizeof(err);
					getsockopt(pfds[i].fd, SOL_SOCKET, SO_ERROR, &err, &elen);
					if (err == 0)
						nm_add_open(open, count, &inflight[i].addr, inflight[i].port);
					else
						stats->connectRefused++;
					close(inflight[i].fd);
					inflight[i] = inflight[--inflightCount];
				}
			}
		} else if (waitMs > 0) {
			struct timespec req = { waitMs / 1000, (waitMs % 1000) * 1000000L };
			nanosleep(&req, NULL);
		}

		/* Reap anything that hit its own deadline regardless of what poll()
		 * returned (it only reports readiness, not who's overdue). */
		clock_gettime(CLOCK_MONOTONIC, &now);
		for (int i = inflightCount - 1; i >= 0; i--) {
			if (nm_ts_cmp(now, inflight[i].deadline) >= 0) {
				stats->pollTimeout++;
				close(inflight[i].fd);
				inflight[i] = inflight[--inflightCount];
			}
		}
	}
}

/* Fills in what is known about open[from..to-1]. */
static void nm_name_hosts(nm_scan_host_t *open, int from, int to, const nm_found_t *found, int foundCount)
{
	for (int i = from; i < to; i++) {
		for (int j = 0; j < foundCount; j++)
			if (IN6_ARE_ADDR_EQUAL(&found[j].addr, &open[i].addr))
				open[i].found = &found[j];
		nm_dns_reverse_lookup(&open[i].addr, open[i].name, sizeof(open[i].name));
		if (!open[i].name[0] && open[i].found)
			nm_wsd_get_name(open[i].found, open[i].name, sizeof(open[i].name));
	}
}

/* Core scan: probes the hosts of the network (see nm_collect_scan_hosts())
 * and those found by nm_discover() except this box's own addresses against
 * ports[] and writes the ones with an open port to NETSCAN_PATH. A device
 * that is also reachable by IPv6 gets one entry with both addresses
 * ("address6"). Own addresses are skipped (see nm_get_own_addrs()) so this
 * box never shows up as a discoverable network share of itself. Caller must
 * hold g_netscan_mutex - this function touches static buffers and isn't safe
 * to run concurrently with itself. */
static void nm_netscan_core(uint32_t ip, int prefix, const uint16_t *ports, int portCount)
{
	static nm_found_t found[DISCOVER_MAX_HOSTS];
	static struct in6_addr hosts[DISCOVER_MAX_HOSTS + NETSCAN_MAX_HOSTS];
	static uint32_t v4Hosts[NETSCAN_MAX_HOSTS];

	struct timespec scanStart;
	clock_gettime(CLOCK_MONOTONIC, &scanStart);

	int foundCount = nm_discover(ip, found);
	int hostCount = 0;
	for (int i = 0; i < foundCount; i++)
		hosts[hostCount++] = found[i].addr;
	int v4Count = nm_collect_scan_hosts(ip, prefix, v4Hosts, NETSCAN_MAX_HOSTS);
	for (int i = 0; i < v4Count; i++) {
		struct in6_addr a = nm_map_v4(v4Hosts[i]);
		bool known = !nm_is_usable(&a);
		for (int j = 0; j < foundCount && !known; j++)
			known = IN6_ARE_ADDR_EQUAL(&found[j].addr, &a);
		if (!known)
			hosts[hostCount++] = a;
	}

	static nm_scan_host_t open[NETSCAN_MAX_OPEN];
	int count = 0;
	nm_scan_stats_t stats = {0};

	nm_connect_scan(hosts, hostCount, ports, portCount, open, &count, &stats);

	nm_load_nameservers();
	nm_name_hosts(open, 0, count, found, foundCount);

	/* Windows answers by IPv6 with its link-local address only, so ask for the
	 * others by name. */
	int v6Count = 0;
	for (int i = 0; i < count && v6Count + DNS_MAX_V6 <= DISCOVER_MAX_HOSTS; i++)
		if (nm_is_v4(&open[i].addr) && open[i].name[0])
			v6Count += nm_dns_lookup_v6(open[i].name, &hosts[v6Count], DNS_MAX_V6);
	int known = count;
	nm_connect_scan(hosts, v6Count, ports, portCount, open, &count, &stats);
	nm_name_hosts(open, known, count, found, foundCount);
	nm_read_macs(open, count);

	for (int i = 0; i < count; i++) {
		if (nm_is_v4(&open[i].addr)) {
			open[i].device = i;
			continue;
		}
		open[i].device = nm_find_v4_host(open, count, &open[i]);
		for (int j = 0; j < i && open[i].device < 0; j++)   /* a device without IPv4 */
			if (!nm_is_v4(&open[j].addr) && ((open[i].hasMac && open[j].hasMac) ? memcmp(open[i].mac, open[j].mac, 6) == 0 : nm_same_identity(&open[i], &open[j])))
				open[i].device = open[j].device;
		if (open[i].device < 0)
			open[i].device = i;
	}

	FILE *out = fopen(NETSCAN_TMP, "w");
	if (!out) {
		LOG("netscan: cannot write %s: %s\n", NETSCAN_TMP, strerror(errno));
		return;
	}
	const char *separator = "";
	fputs("{\n  \"scan\": [\n", out);
	for (int i = 0; i < count; i++) {
		if (open[i].device != i)
			continue;
		const char *hostname = open[i].name;
		for (int j = 0; j < count && !hostname[0]; j++)
			if (open[j].device == i)
				hostname = open[j].name;
		for (int p = 0; p < portCount; p++) {
			int v6 = nm_best_v6(open, count, i, p);
			bool v4 = nm_is_v4(&open[i].addr) && (open[i].ports & (1u << p));
			if (!v4 && v6 < 0)
				continue;
			fprintf(out, "%s    {\"address\": \"%s\", \"port\": %u, \"state\": \"open\", \"hostname\": \"%s\"",
				separator, nm_addr_to_str(v4 ? &open[i].addr : &open[v6].addr), ports[p], hostname);
			if (v4 && v6 >= 0)
				fprintf(out, ", \"address6\": \"%s\"", nm_addr_to_str(&open[v6].addr));
			fputs("}", out);
			separator = ",\n";
		}
	}
	fputs("\n  ]\n}\n", out);
	fclose(out);
	rename(NETSCAN_TMP, NETSCAN_PATH);
	if (verbose) {
		struct timespec scanEnd;
		clock_gettime(CLOCK_MONOTONIC, &scanEnd);
		long elapsedMs = (scanEnd.tv_sec - scanStart.tv_sec) * 1000 +
			(scanEnd.tv_nsec - scanStart.tv_nsec) / 1000000L;
		LOG("netscan: wrote %s (%d open, %d hosts scanned, %d answered to the discovery) in %ldms "
			"[socketFail=%d connectImmediateFail=%d connectRefused=%d pollTimeout=%d]\n",
			NETSCAN_PATH, count, hostCount, foundCount, elapsedMs,
			stats.socketFail, stats.connectImmediateFail, stats.connectRefused,
			stats.pollTimeout);
	}
}

/* Parses "a.b.c.d/prefix,port[,port...]" and runs nm_netscan_core(). Caller
 * must hold g_netscan_mutex. Returns 0 if the scan ran (regardless of how
 * many ports came back open), 1 on a parameter error. */
static int doNetscan(const char *data)
{
	char dataCopy[256];
	strncpy(dataCopy, data, sizeof(dataCopy) - 1);
	dataCopy[sizeof(dataCopy) - 1] = '\0';

	char *saveptr = NULL;
	char *cidrPart = strtok_r(dataCopy, ",", &saveptr);
	if (!cidrPart)
		return 1;

	char *slash = strchr(cidrPart, '/');
	if (!slash)
		return 1;
	*slash = '\0';
	int prefix = atoi(slash + 1);
	if (prefix < 8 || prefix > 30)
		return 1;

	struct in_addr netAddr;
	if (inet_pton(AF_INET, cidrPart, &netAddr) != 1)
		return 1;

	uint16_t ports[NETSCAN_MAX_PORTS];
	int portCount = 0;
	char *portTok;
	while ((portTok = strtok_r(NULL, ",", &saveptr)) != NULL && portCount < NETSCAN_MAX_PORTS) {
		int p = atoi(portTok);
		if (p <= 0 || p > 65535)
			continue;
		ports[portCount++] = (uint16_t)p;
	}
	if (portCount == 0)
		return 1;

	nm_netscan_core(ntohl(netAddr.s_addr), prefix, ports, portCount);
	return 0;
}

/* Reads ifindex's IPv4 address + prefix length via SIOCGIFADDR/
 * SIOCGIFNETMASK. Returns 0 on any failure (no address assigned yet,
 * ioctl error, ...), 1 on success. */
static int nm_get_ifindex_ipv4(unsigned int ifindex, uint32_t *outIp, int *outPrefix)
{
	char ifname[IFNAMSIZ] = {0};
	if (!if_indextoname(ifindex, ifname))
		return 0;

	int sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock < 0)
		return 0;

	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
	if (ioctl(sock, SIOCGIFADDR, &ifr) < 0) { close(sock); return 0; }
	uint32_t ip = ntohl(((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr.s_addr);

	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
	if (ioctl(sock, SIOCGIFNETMASK, &ifr) < 0) { close(sock); return 0; }
	uint32_t mask = ntohl(((struct sockaddr_in *)&ifr.ifr_netmask)->sin_addr.s_addr);
	close(sock);

	if (ip == 0 || mask == 0 || mask == 0xFFFFFFFF)
		return 0;

	*outIp = ip;
	*outPrefix = __builtin_popcount(mask);
	return 1;
}

/* Unattended discovery: waits (polling every second) until the interface
 * owning the system's default route has a usable IPv4 address, then runs
 * nm_netscan_core() against that interface's subnet with fixed SMB/NFS
 * ports, sleeps 3s (lets ARP/routing settle a little further, catches
 * neighbors that were still INCOMPLETE on the first pass), and scans once
 * more, except for networks larger than a /24. Ports are fixed (not
 * caller-specified) since this runs unattended with no caller to ask.
 *
 * The "wait until ready" loop can block for as long as the box takes to
 * get an IP (DHCP still negotiating, cable unplugged, WiFi not yet
 * associated - could be indefinite). monitor_thread()'s own while(running)
 * loop is its actual job (LINK/IP/IFACE events, the daemon_net.socket
 * accept()) and must keep running regardless, so this never runs inline in
 * that thread - see nm_autoscan_thread() below, spawned once at startup. */
/* Waits (polling every second, bounded) for /etc/resolv.conf to carry a
 * usable "nameserver" line. On some boxes the DHCP client brings the
 * interface's IPv4 address up - visible to nm_get_ifindex_ipv4() - before
 * it has finished writing resolv.conf, so starting the scan right after
 * "IP ready" can hit a still-empty/missing resolv.conf and silently skip
 * every reverse-DNS hostname lookup in nm_dns_reverse_lookup() for this
 * autoscan pass (a plain daemon restart later doesn't race this way since
 * resolv.conf is already populated from the earlier boot). Bounded to
 * NM_RESOLVCONF_WAIT_MAX_S so a network with no DNS configured (static IP,
 * no nameserver) doesn't stall the autoscan. */
#define NM_RESOLVCONF_WAIT_MAX_S 10
static void nm_wait_for_resolvconf(void)
{
	for (int i = 0; i < NM_RESOLVCONF_WAIT_MAX_S && running; i++) {
		FILE *f = fopen("/etc/resolv.conf", "r");
		if (f) {
			char line[256];
			int found = 0;
			while (fgets(line, sizeof(line), f)) {
				char probe[64];
				if (sscanf(line, "nameserver %63s", probe) == 1) {
					found = 1;
					break;
				}
			}
			fclose(f);
			if (found)
				return;
		}
		sleep(1);
	}
}

static void nm_run_autoscan(void)
{
	static const uint16_t ports[] = { 445, 2049 };
	uint32_t ip = 0;
	int prefix = 0;

	while (running) {
		struct nm_default_route routes[NM_MAX_DEFAULT_ROUTES];
		unsigned int winner = 0;
		nm_scan_default_routes(routes, NM_MAX_DEFAULT_ROUTES, &winner);
		if (winner != 0 && nm_get_ifindex_ipv4(winner, &ip, &prefix) &&
		    prefix >= 8 && prefix <= 30)
			break;
		sleep(1);
	}
	if (!running)
		return;

	nm_wait_for_resolvconf();
	if (!running)
		return;

	pthread_mutex_lock(&g_netscan_mutex);
	nm_netscan_core(ip, prefix, ports, 2);
	pthread_mutex_unlock(&g_netscan_mutex);

	if (prefix < 24)   /* takes long enough for everything to settle, don't block other scans */
		return;
	sleep(3);
	if (!running)
		return;

	pthread_mutex_lock(&g_netscan_mutex);
	nm_netscan_core(ip, prefix, ports, 2);
	pthread_mutex_unlock(&g_netscan_mutex);
}

static void *nm_autoscan_thread(void *arg)
{
	(void)arg;
	nm_run_autoscan();
	return NULL;
}

int processMessage(char *inData)
{
	char *tmp;
	char command[32];
	char data[256];
	char cmd[512];
	int rc;

	tmp = strchr(inData, ',');

	if (tmp)
	{
		size_t clen = (size_t)(tmp - inData);
		if (clen >= sizeof(command))
			return -1;
		strncpy(command, inData, clen);
		command[clen] = '\0';
		strncpy(data, tmp + 1, sizeof(data) - 1);
		data[sizeof(data) - 1] = '\0';
	}
	else
	{
		strncpy(command, inData, sizeof(command) - 1);
		command[sizeof(command) - 1] = '\0';
		data[0] = '\0';
	}

	/* Strip trailing newlines from command and data */
	size_t clen = strlen(command);
	while (clen > 0 && command[clen - 1] == '\n')
		command[--clen] = '\0';

	size_t dlen = strlen(data);
	while (dlen > 0 && data[dlen - 1] == '\n')
		data[--dlen] = '\0';

	if (verbose)
		LOG("processMessage Command='%s' Data='%s'\n", command, data);

	if (strcmp(command, CMD_SWITCH_CAM) == 0)
	{
		rc = system("/etc/init.d/softcam stop");
		usleep(500000);
		if (verbose)
			LOG("softcam stop -> RC %d\n", rc);
		unlink("/etc/init.d/softcam");
		char target[300];
		snprintf(target, sizeof(target), "/etc/init.d/softcam.%s", data);
		rc = symlink(target, "/etc/init.d/softcam");
		if (verbose)
			LOG("symlink softcam.%s -> RC %d\n", data, rc);
		rc = system("/etc/init.d/softcam start");
		if (verbose)
			LOG("softcam start -> RC %d\n", rc);
	}
	else if (strcmp(command, CMD_SWITCH_CARDSERVER) == 0)
	{
		rc = system("/etc/init.d/cardserver stop");
		usleep(500000);
		if (verbose)
			LOG("cardserver stop -> RC %d\n", rc);
		unlink("/etc/init.d/cardserver");
		char target[300];
		snprintf(target, sizeof(target), "/etc/init.d/cardserver.%s", data);
		rc = symlink(target, "/etc/init.d/cardserver");
		if (verbose)
			LOG("symlink cardserver.%s -> RC %d\n", data, rc);
		rc = system("/etc/init.d/cardserver start");
		if (verbose)
			LOG("cardserver start -> RC %d\n", rc);
	}
	else if (strcmp(command, CMD_IFDOWN) == 0)
	{
		/* data may be a comma-separated list of interfaces */
		char dataCopy[sizeof(data)];
		strncpy(dataCopy, data, sizeof(dataCopy) - 1);
		dataCopy[sizeof(dataCopy) - 1] = '\0';
		char *saveptr = NULL;
		char *tok = strtok_r(dataCopy, ",", &saveptr);
		rc = 0;
		while (tok)
		{
			while (*tok == ' ') tok++;
			size_t ilen = strlen(tok);
			while (ilen > 0 && tok[ilen - 1] == ' ') tok[--ilen] = '\0';
			if (ilen == 0 || ilen >= IFNAMSIZ)
				return -1;
			for (size_t i = 0; i < ilen; i++) {
				char c = tok[i];
				if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				      (c >= '0' && c <= '9') || c == '.' || c == '-' ||
				      c == ':' || c == '_'))
					return -1;
			}
			snprintf(cmd, sizeof(cmd), "/sbin/ifdown %s", tok);
			int r = system(cmd);
			if (verbose) LOG("ifdown %s -> RC %d\n", tok, r);
			if (r != 0) rc = r;
			/* ifdown doesn't reliably remove leftover addresses (e.g. a stale
			 * DHCP lease) on every setup - flush explicitly so a down interface
			 * never keeps reporting an address to netifaces/ifaddresses(). */
			snprintf(cmd, sizeof(cmd), "/sbin/ip addr flush dev %s 2>/dev/null", tok);
			int rf = system(cmd);
			if (verbose) LOG("ip addr flush dev %s -> RC %d\n", tok, rf);
			tok = strtok_r(NULL, ",", &saveptr);
		}
	}
	else if (strcmp(command, CMD_PING) == 0)
	{
		char dataCopy[sizeof(data)];
		strncpy(dataCopy, data, sizeof(dataCopy) - 1);
		dataCopy[sizeof(dataCopy) - 1] = '\0';
		char *saveptr = NULL;
		char *ifacePart = strtok_r(dataCopy, ",", &saveptr);
		char *hostPart = strtok_r(NULL, ",", &saveptr);
		if (!ifacePart || !hostPart)
			return -1;
		size_t ilen = strlen(ifacePart);
		if (ilen == 0 || ilen >= IFNAMSIZ)
			return -1;
		for (size_t i = 0; i < ilen; i++) {
			char c = ifacePart[i];
			if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			      (c >= '0' && c <= '9') || c == '.' || c == '-' ||
			      c == ':' || c == '_'))
				return -1;
		}
		int ok = (doPing(ifacePart, hostPart, 2000) == 0);
		if (verbose) LOG("ping %s via %s -> %s\n", hostPart, ifacePart, ok ? "OK" : "FAIL");
		rc = ok ? 0 : (1 << 8);
	}
	else if (strcmp(command, CMD_RESOLVE) == 0)
	{
		int ok = (doResolve(data) == 0);
		if (verbose) LOG("resolve %s -> %s\n", data, ok ? "OK" : "FAIL");
		rc = ok ? 0 : (1 << 8);
	}
	else if (strcmp(command, CMD_NETSCAN) == 0)
	{
		pthread_mutex_lock(&g_netscan_mutex);
		int ok = (doNetscan(data) == 0);
		pthread_mutex_unlock(&g_netscan_mutex);
		if (verbose) LOG("netscan %s -> %s\n", data, ok ? "OK" : "FAIL");
		rc = ok ? 0 : (1 << 8);
	}
	else
	{
		if (strcmp(command, CMD_RESTART) == 0)
		{
			snprintf(cmd, sizeof(cmd), "/etc/init.d/%s restart", data);
		}
		else if (strcmp(command, CMD_STOP) == 0)
		{
			snprintf(cmd, sizeof(cmd), "/etc/init.d/%s stop", data);
		}
		else if (strcmp(command, CMD_START) == 0)
		{
			snprintf(cmd, sizeof(cmd), "/etc/init.d/%s start", data);
		}
		else if (strcmp(command, CMD_NETRESTART) == 0)
		{
			if (strlen(data) > 0)
				snprintf(cmd, sizeof(cmd), "%s restart %s", NETRESTARTER_SH, data);
			else
				snprintf(cmd, sizeof(cmd), "%s restart", NETRESTARTER_SH);
		}
		else if (strcmp(command, CMD_IFUP) == 0 || strcmp(command, CMD_WLANDOWN) == 0)
		{
			/* single interface only */
			size_t ilen = strlen(data);
			if (ilen == 0 || ilen >= IFNAMSIZ)
				return -1;
			for (size_t i = 0; i < ilen; i++) {
				char c = data[i];
				if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				      (c >= '0' && c <= '9') || c == '.' || c == '-' ||
				      c == ':' || c == '_'))
					return -1;
			}
			if (strcmp(command, CMD_IFUP) == 0)
				snprintf(cmd, sizeof(cmd), "/sbin/ifup %s", data);
			else
				snprintf(cmd, sizeof(cmd), "%s stop %s", WLANACTIVATOR_SH, data);
		}
		else if (strcmp(command, CMD_WLANUP) == 0)
		{
			/* data = "<iface>[,<networkId>]" - networkId pins wpa_supplicant to
			 * exactly that one saved network (wpa_cli select_network in
			 * wlanactivator) instead of letting it auto-pick/roam among every
			 * enabled network in wpa_supplicant.conf. */
			char dataCopy[sizeof(data)];
			strncpy(dataCopy, data, sizeof(dataCopy) - 1);
			dataCopy[sizeof(dataCopy) - 1] = '\0';
			char *saveptr = NULL;
			char *ifacePart = strtok_r(dataCopy, ",", &saveptr);
			char *netIdPart = strtok_r(NULL, ",", &saveptr);
			if (!ifacePart)
				return -1;
			size_t ilen = strlen(ifacePart);
			if (ilen == 0 || ilen >= IFNAMSIZ)
				return -1;
			for (size_t i = 0; i < ilen; i++) {
				char c = ifacePart[i];
				if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				      (c >= '0' && c <= '9') || c == '.' || c == '-' ||
				      c == ':' || c == '_'))
					return -1;
			}
			if (netIdPart)
			{
				size_t nlen = strlen(netIdPart);
				if (nlen == 0 || nlen >= 16)
					return -1;
				for (size_t i = 0; i < nlen; i++) {
					if (netIdPart[i] < '0' || netIdPart[i] > '9')
						return -1;
				}
				snprintf(cmd, sizeof(cmd), "%s start %s %s", WLANACTIVATOR_SH, ifacePart, netIdPart);
			}
			else
				snprintf(cmd, sizeof(cmd), "%s start %s", WLANACTIVATOR_SH, ifacePart);
		}
		else
			return -1;

		rc = system(cmd);
		if (verbose)
			LOG("RC %d\n", rc);
	}
	return rc;
}
