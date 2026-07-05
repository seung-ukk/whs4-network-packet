#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <netinet/in.h>
#include <ctype.h>
#include <pcap/pcap.h>

/* Ethernet header */
struct ethheader {
  u_char  ether_dhost[6]; /* destination host address */
  u_char  ether_shost[6]; /* source host address */
  u_short ether_type;     /* protocol type (IP, ARP, RARP, etc) */
};

/* IP Header */
struct ipheader {
  unsigned char      iph_ihl:4, // IP header length
                     iph_ver:4; // IP version
  unsigned char      iph_tos; // Type of service
  unsigned short int iph_len; // IP Packet length (data + header)
  unsigned short int iph_ident; // Identification
  unsigned short int iph_flag:3, // Fragmentation flags
                     iph_offset:13; // Flags offset
  unsigned char      iph_ttl; // Time to Live
  unsigned char      iph_protocol; // Protocol type
  unsigned short int iph_chksum; // IP datagram checksum
  struct  in_addr    iph_sourceip; // Source IP address
  struct  in_addr    iph_destip;   // Destination IP address
};

static void print_mac_address(const u_char *addr) {
    for (int i = 0; i < 6; i++) {
        printf("%02X", addr[i]);
        if (i < 5) printf(":");
    }
}

static int is_http_payload(const u_char *data, int length) {
    /* Search for common HTTP method/response tokens anywhere in the payload.
       This is a lightweight improvement over checking only the payload start.
       Full TCP stream reassembly is required for perfect detection. */
    const char *tokens[] = {"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "HTTP/"};
    const int token_count = sizeof(tokens) / sizeof(tokens[0]);
    for (int t = 0; t < token_count; t++) {
        int tklen = strlen(tokens[t]);
        if (length < tklen) continue;
        for (int i = 0; i <= length - tklen; i++) {
            if (strncasecmp((const char *)(data + i), tokens[t], tklen) == 0) return 1;
        }
    }
    return 0;
}

static void print_payload(const u_char *payload, int length) {
    int limit = length < 512 ? length : 512;
    for (int i = 0; i < limit; i++) {
        unsigned char c = payload[i];
        if (isprint(c) || c == '\r' || c == '\n' || c == '\t') {
            putchar(c);
        } else {
            putchar('.');
        }
    }
    if (length > limit) {
        printf("... (truncated %d bytes)", length - limit);
    }
    putchar('\n');
}

void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    struct ethheader *eth;
    struct ipheader *ip;
    struct tcphdr *tcp;
    const u_char *payload;
    int ip_header_length;
    int tcp_header_length;
    int payload_length;

    /* Basic capture length checks to avoid reading past captured data. */
    if (header->caplen < sizeof(struct ethheader)) return;
    eth = (struct ethheader *)packet;

    if (ntohs(eth->ether_type) != 0x0800) {
        return; /* IPv4가 아니면 처리하지 않음 */
    }

    /* Require at least minimal IP header present (20 bytes) */
    if (header->caplen < sizeof(struct ethheader) + 20) return;
    ip = (struct ipheader *)(packet + sizeof(struct ethheader));

    if (ip->iph_ver != 4) {
        return; /* IPv4만 처리 */
    }

    ip_header_length = ip->iph_ihl * 4;
    if (ip_header_length < 20) {
        return; /* IP 헤더 길이 오류 */
    }

    /* Ensure the full IP header was captured */
    if (header->caplen < sizeof(struct ethheader) + ip_header_length) return;

    if (ip->iph_protocol != IPPROTO_TCP) {
        return; /* TCP 패킷만 처리 */
    }

    /* Require at least minimal TCP header present (20 bytes) */
    if (header->caplen < sizeof(struct ethheader) + ip_header_length + 20) return;
    tcp = (struct tcphdr *)(packet + sizeof(struct ethheader) + ip_header_length);
    tcp_header_length = tcp->doff * 4;
    if (tcp_header_length < 20) {
        return; /* TCP 헤더 길이 오류 */
    }

    /* Ensure the full TCP header was captured */
    if (header->caplen < sizeof(struct ethheader) + ip_header_length + tcp_header_length) return;

    payload = packet + sizeof(struct ethheader) + ip_header_length + tcp_header_length;
    payload_length = header->caplen - (sizeof(struct ethheader) + ip_header_length + tcp_header_length);
    if (payload_length < 0) payload_length = 0;

    printf("================ Packet Captured ================\n");
    printf("Ethernet Header:\n");
    printf("  Src MAC : "); print_mac_address(eth->ether_shost); printf("\n");
    printf("  Dst MAC : "); print_mac_address(eth->ether_dhost); printf("\n");

    printf("IP Header:\n");
    printf("  Src IP  : %s\n", inet_ntoa(ip->iph_sourceip));
    printf("  Dst IP  : %s\n", inet_ntoa(ip->iph_destip));
    printf("  Protocol: %u\n", ip->iph_protocol);

    printf("TCP Header:\n");
    printf("  Src Port: %u\n", ntohs(tcp->source));
    printf("  Dst Port: %u\n", ntohs(tcp->dest));

    if (payload_length > 0) {
        if (is_http_payload(payload, payload_length)) {
            printf("HTTP Message Detected (%d bytes):\n", payload_length);
            print_payload(payload, payload_length);
        } else {
            printf("Non-HTTP TCP payload (%d bytes)\n", payload_length);
        }
    } else {
        printf("No payload\n");
    }
    printf("=================================================\n\n");
}

int main(int argc, char *argv[]) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    char *device = NULL;
    pcap_if_t *alldevs = NULL;
    int dlt;

    if (argc > 1) {
        device = argv[1];
    } else {
        if (pcap_findalldevs(&alldevs, errbuf) == -1) {
            fprintf(stderr, "pcap_findalldevs failed: %s\n", errbuf);
            return 1;
        }
        if (alldevs == NULL) {
            fprintf(stderr, "No devices found\n");
            return 1;
        }
        /* pick first device */
        device = alldevs->name;
    }

    printf("Opening device: %s\n", device);
    handle = pcap_open_live(device, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Could not open device %s: %s\n", device, errbuf);
        if (alldevs) pcap_freealldevs(alldevs);
        return 2;
    }

    dlt = pcap_datalink(handle);
    if (dlt != DLT_EN10MB) {
        fprintf(stderr, "Unsupported link layer type %d. Ethernet header parsing requires DLT_EN10MB.\n", dlt);
        pcap_close(handle);
        return 3;
    }

    printf("Listening on %s (Ethernet) and filtering TCP packets...\n", device);
    /* Apply a BPF filter for TCP packets to reduce user-space processing */
    struct bpf_program fp;
    if (pcap_compile(handle, &fp, "tcp", 1, PCAP_NETMASK_UNKNOWN) == 0) {
        pcap_setfilter(handle, &fp);
        pcap_freecode(&fp);
    }

    if (pcap_loop(handle, -1, packet_handler, NULL) < 0) {
        fprintf(stderr, "pcap_loop failed: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        if (alldevs) pcap_freealldevs(alldevs);
        return 4;
    }
    pcap_close(handle);
    if (alldevs) pcap_freealldevs(alldevs);
    return 0;
}
