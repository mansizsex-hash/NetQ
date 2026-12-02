#include<pcap.h>
#include<iostream>
#include<cstring>
#include<vector>
#include<iomanip>
#include<set>
#include<algorithm>
#include<stack>
#include<deque>
#include<map>
#include<unordered_map>
#include<cmath>
#include<queue>
#include<cstdint>
#include<bits/stdc++.h>

using namespace std;
using ll = long long;
const int inf = 1e9+7;

struct ICMP_m{
    uint8_t type_icmp;
    uint8_t code_icmp;
    uint16_t check_sum_icmp;
    uint16_t idenf_icmp;
    uint16_t number_icmp;
    uint32_t next_adres_icmp;
    uint8_t bait_crash_icmp;
};

struct UDP_m {
    uint16_t source_port_udp;
    uint16_t destination_port_udp;
    uint16_t len_udp;
    uint16_t check_sum_udp;
};

struct TCP_m {
    uint16_t source_port_tcp;
    uint16_t destination_port_tcp;
    uint32_t sequence_number_tcp;
    uint32_t ack_number_tcp;
    uint16_t data_offset_tcp;
    uint16_t window_size_tcp;
    uint16_t check_sum_tcp;
    uint16_t urgent_pointer_tcp;
    uint8_t len_tcp;
    uint8_t reserve_tcp;
    uint16_t flags_tcp;
};

struct DNS_m_header {
    uint16_t ID_dns_header;
    uint16_t flags_dns_header;
    uint16_t QDCOUNT_dns_header;
    uint16_t ANCOUNT_dns_header;
    uint16_t NSCOUNT_dns_header;
    uint16_t ARCOUNT_dns_header;
};

struct DNS_m_question {
    vector<string> names_dns_question;
    uint16_t type_dns_question;
    uint16_t class_dns_question;
    int last_ind_question;
};

struct DNS_m_answer {
    string name_dns_answer;
    uint16_t type_dns_answer;
    uint16_t class_dns_answer;
    uint32_t TTL_dns_answer;
    uint16_t RDL_dns_answer;
    u_char* rdata_dns_answer;
    int last_ind_dns_answer;
};

ICMP_m ICMP_pars(const u_char* pct_data, int icmp_ind) {
    ICMP_m icmp{};
    icmp.type_icmp = static_cast<uint8_t>(pct_data[icmp_ind]);
    icmp.code_icmp = static_cast<uint8_t>(pct_data[icmp_ind + 1]);
    icmp.check_sum_icmp = (static_cast<uint16_t>(pct_data[icmp_ind + 2]) << 8) | static_cast<uint16_t>(pct_data[icmp_ind + 3]);

    switch(icmp.type_icmp) {
        case 0: {
            icmp.idenf_icmp = (static_cast<uint16_t>(pct_data[icmp_ind + 4]) << 8) |
                              static_cast<uint16_t>(pct_data[icmp_ind + 5]);
            icmp.number_icmp = (static_cast<uint16_t>(pct_data[icmp_ind + 6]) << 8) |
                              static_cast<uint16_t>(pct_data[icmp_ind + 7]);
            break;
        } case 5: {
            icmp.next_adres_icmp =
                (static_cast<uint32_t>(pct_data[icmp_ind + 4]) << 24) |
                (static_cast<uint32_t>(pct_data[icmp_ind + 5]) << 16) |
                (static_cast<uint32_t>(pct_data[icmp_ind + 6]) << 8) |
                static_cast<uint32_t>(pct_data[icmp_ind + 7]);
            break;
        } case 8: {
            icmp.idenf_icmp = (static_cast<uint16_t>(pct_data[icmp_ind + 4]) << 8) |
                              static_cast<uint16_t>(pct_data[icmp_ind + 5]);
            icmp.number_icmp = (static_cast<uint16_t>(pct_data[icmp_ind + 6]) << 8) |
                               static_cast<uint16_t>(pct_data[icmp_ind + 7]);
            break;
        } case 12: {
            icmp.bait_crash_icmp = static_cast<uint8_t>(pct_data[icmp_ind + 4]);
            break;
        }
    }

    return icmp;
}

UDP_m UDP_pars(const u_char* pct_data, int udp_ind) {
    UDP_m udp{};
    udp.source_port_udp = static_cast<uint16_t>(pct_data[udp_ind] << 8) | static_cast<uint16_t>(pct_data[udp_ind + 1]);
    udp.destination_port_udp = static_cast<uint16_t>(pct_data[udp_ind + 2] << 8) | static_cast<uint16_t>(pct_data[udp_ind + 3]);
    udp.len_udp = static_cast<uint16_t>(pct_data[udp_ind + 4] << 8) | static_cast<uint16_t>(pct_data[udp_ind + 5]);
    udp.check_sum_udp = static_cast<uint16_t>(pct_data[udp_ind + 6] << 8) | static_cast<uint16_t>(pct_data[udp_ind + 7]);
    return udp;
}

TCP_m TCP_pars(const u_char* pct_data, int tcp_ind) {
    TCP_m tcp{};
    tcp.source_port_tcp = static_cast<uint16_t>(pct_data[tcp_ind] << 8) | static_cast<uint16_t>(pct_data[tcp_ind + 1]);
    tcp.destination_port_tcp = static_cast<uint16_t>(pct_data[tcp_ind + 2] << 8) | static_cast<uint16_t>(pct_data[tcp_ind + 3]);
    tcp.sequence_number_tcp = (static_cast<uint32_t>(pct_data[tcp_ind + 4]) << 24) |
                              (static_cast<uint32_t>(pct_data[tcp_ind + 5]) << 16) |
                              (static_cast<uint32_t>(pct_data[tcp_ind + 6]) << 8) |
                              static_cast<uint32_t>(pct_data[tcp_ind + 7]);
    tcp.ack_number_tcp = (static_cast<uint32_t>(pct_data[tcp_ind + 8]) << 24) |
                         (static_cast<uint32_t>(pct_data[tcp_ind + 9]) << 16) |
                         (static_cast<uint32_t>(pct_data[tcp_ind + 10]) << 8) |
                         static_cast<uint32_t>(pct_data[tcp_ind + 11]);
    tcp.data_offset_tcp = static_cast<uint16_t>(pct_data[tcp_ind + 12] << 8) | static_cast<uint16_t> (pct_data[tcp_ind + 13]);
    tcp.window_size_tcp = static_cast<uint16_t>(pct_data[tcp_ind + 14] << 8) | static_cast<uint16_t>(pct_data[tcp_ind + 15]);
    tcp.check_sum_tcp = static_cast<uint16_t>(pct_data[tcp_ind + 16] << 8) | static_cast<uint16_t>(pct_data[tcp_ind + 17]);
    tcp.urgent_pointer_tcp = static_cast<uint16_t>(pct_data[tcp_ind + 18] << 8) | static_cast<uint16_t>(pct_data[tcp_ind + 19]);

    bitset<16> bs(tcp.data_offset_tcp);
    tcp.len_tcp = 0; // длина tcp заголовка
    for (int i = 12; i < 16; i++) {
        if (bs[i] == 1) {
            tcp.len_tcp += (1LL << i - 12);
        }
    }
    tcp.len_tcp *= 4;
    tcp.reserve_tcp = 0;
    for (int i = 9; i < 12; i++) {
        if (bs[i] == 1) {
            tcp.reserve_tcp += (1 << i - 9);
        }
    }
    tcp.flags_tcp = 0;
    for (int i = 0; i < 9; i++) {
        if (bs[i] == 1) {
            tcp.flags_tcp += (1 << i);
        }
    }
    return tcp;
}

DNS_m_header DNS_header_pars(const u_char* pct_data, int dns_ind) {
    DNS_m_header dns{};
    dns.ID_dns_header = static_cast<uint16_t>(pct_data[dns_ind] << 8) | static_cast<uint16_t>(pct_data[dns_ind + 1]);
    dns.flags_dns_header = static_cast<uint16_t>(pct_data[dns_ind + 2] << 8) | static_cast<uint16_t>(pct_data[dns_ind + 3]);
    dns.QDCOUNT_dns_header = static_cast<uint16_t>(pct_data[dns_ind + 4] << 8) | static_cast<uint16_t>(pct_data[dns_ind + 5]);
    dns.ANCOUNT_dns_header = static_cast<uint16_t>(pct_data[dns_ind + 6] << 8) | static_cast<uint16_t>(pct_data[dns_ind + 7]);
    dns.NSCOUNT_dns_header = static_cast<uint16_t>(pct_data[dns_ind + 8] << 8) | static_cast<uint16_t>(pct_data[dns_ind + 9]);
    dns.ARCOUNT_dns_header = static_cast<uint16_t>(pct_data[dns_ind + 10] << 8) | static_cast<uint16_t>(pct_data[dns_ind + 11]);
    return dns;
}

DNS_m_question DNS_question(const u_char* pct_data, int dns_ind) {
    DNS_m_question dns{};
    uint16_t ind = dns_ind;

    while ((int)pct_data[ind] != 0) {
        int size = (int)pct_data[ind];
        string name;
        ind++;
        for (int i = 0; i < size; i++) {
            name.push_back(static_cast<char>(pct_data[ind]));
            ind++;
        }

        dns.names_dns_question.push_back(name);
    }

    ind++;
    dns.type_dns_question = static_cast<uint16_t>(pct_data[ind] << 8) | static_cast<uint16_t>(pct_data[ind + 1]);
    dns.class_dns_question = static_cast<uint16_t>(pct_data[ind + 2] << 8) | static_cast<uint16_t>(pct_data[ind + 3]);
    dns.last_ind_question = ind + 4;

    return dns;
}

DNS_m_answer DNS_answer(const u_char* pct_data, int dns_ind) {
    DNS_m_answer dns{};
    uint16_t ind = dns_ind;

    while ((int)pct_data[ind] != 0 && (pct_data[ind] & 0xC0) != 0xC0) {
        int size = (int)pct_data[ind];
        string name;
        ind++;
        for (int i = 0; i < size; i++) {
            name.push_back(static_cast<char>(pct_data[ind]));
            ind++;
        }

        dns.name_dns_answer += name + ".";
    }

    if ((pct_data[ind] & 0xC0) == 0xC0) {
        uint16_t pointer = (static_cast<uint16_t>(pct_data[ind] & 0x3F) << 8) | static_cast<uint16_t>(pct_data[ind + 1]);
        dns.name_dns_answer += " (pointer to " + to_string(pointer) + ")";
        ind += 2;
    } else {
        ind++;
    }
    dns.type_dns_answer = static_cast<uint16_t>(pct_data[ind] << 8) | static_cast<uint16_t>(pct_data[ind + 1]);
    dns.class_dns_answer = static_cast<uint16_t>(pct_data[ind + 2] << 8) | static_cast<uint16_t>(pct_data[ind + 3]);
    dns.TTL_dns_answer = (static_cast<uint32_t>(pct_data[ind + 4]) << 24) |
                         (static_cast<uint32_t>(pct_data[ind + 5]) << 16) |
                         (static_cast<uint32_t>(pct_data[ind + 6]) << 8) |
                         static_cast<uint32_t>(pct_data[ind + 7]);
    dns.RDL_dns_answer = static_cast<uint16_t>(pct_data[ind + 8] << 8) | static_cast<uint16_t>(pct_data[ind + 9]);
    dns.rdata_dns_answer = new u_char[dns.RDL_dns_answer];
    for (int i = 0; i < dns.RDL_dns_answer; i++) {
        dns.rdata_dns_answer[i] = pct_data[ind + 10 + i];
    }

    ind += (10 + dns.RDL_dns_answer);
    dns.last_ind_dns_answer = ind;
    return dns;
}
//g++ parser.cpp -o parser -lpcap

int main() {
    std::ios_base::sync_with_stdio(0);
    std::cin.tie(0);
    std::cout.tie(0);

    cout << "hello, world, idi nahui" << '\n';
    char errbuf[PCAP_ERRBUF_SIZE];

    pcap_if_t* x;
    pcap_findalldevs(&x, errbuf); // x - сетевой режим, errbuf - буфер ошибки

    struct pcap_pkthdr* pct_header; //структура под заголовок пакета(время получения пакета, сколько байт реально захваченоЮ исходная длина пакета)
    const u_char* pct_data;

    while (x != nullptr) {
        if (strcmp(x -> name, "wlo1") == 0) { //сравнение строки и char
            //dev - нужен чтобы libcap понимала как с ними работать и каким захватом обрабатывать
            pcap_t* dev = pcap_open_live(x -> name, 65535, 0, 1000, errbuf); // 5 параметров: сетевой режим, макс размер, promiscuous mode, таймаут, буфер ошибки
            if (dev == nullptr) {
                cout << "ошибка" << '\n' << errbuf;
            } else {
                //получение пакета
                while (true) {
                    cout << "=== START PACKET ===" << '\n';
                    pcap_next_ex(dev, &pct_header, &pct_data);
                    long tm = pct_header -> ts.tv_sec;
                    long reallen = pct_header -> caplen;
                    long nowlen = pct_header -> len;

                    cout << "время получения: " << tm << '\n';
                    cout << "захваченный размер: " << reallen << '\n';
                    cout << "изначальный размер пакета: " << nowlen << '\n';

                    vector<int> mac_output, mac_input;//векторы под мак адреса отправителя и получателя

                    for (int i = 0; i < 12; i++) {
                        if (i < 6) {
                            mac_input.push_back((int)pct_data[i]); //заполнение mac_input
                        } else {
                            mac_output.push_back((int)pct_data[i]); // заполнение mac_output
                        }
                    }

                    cout << "mac-адрес отправителя: ";

                    for (auto &c : mac_input) {
                        cout << hex << setw(2) << setfill('0') << c << ':';
                    }

                    cout << '\n';
                    cout << "mac-адрес получателя: ";

                    for (auto &c : mac_output) {
                        cout << hex << setw(2) << setfill('0') << c << ':';
                    }

                    cout << dec;

                    cout << '\n';
                    uint16_t type = static_cast<uint16_t>(pct_data[12] << 8) | static_cast<uint16_t>(pct_data[13]); //интернет тип/протокол
                    if (type == 0x0800) {
                        cout << "интернет тип: IPv4" << '\n';
                        bitset<8> bs((int)pct_data[14]);
                        int sum = 0; // подсчет длины ip заголовка

                        for (int i = 0; i < 4; i++) {
                            if (bs[i] == 1) sum += pow(2, i);
                        }

                        sum = sum * 4;
                        cout << dec << "длина ip заголовка: " << sum << '\n'; 

                        //дальше деление на стандартные поля ip заголовка
                        
                        uint16_t TotLen = static_cast<uint16_t>(pct_data[16] << 8) | static_cast<uint16_t>(pct_data[17]); //вся длина пакета для ip4 вместе полезной инфой
                        uint16_t Idenf =static_cast<uint16_t>(pct_data[18] << 8) | static_cast<uint16_t>(pct_data[19]); //идентификатор для разобранных пакетов
                        uint16_t Flags_Fragmet = static_cast<uint16_t>(pct_data[20] << 8) | static_cast<uint16_t>(pct_data[21]);
                        uint8_t TTL = static_cast<uint8_t>(pct_data[22]);
                        uint8_t protocol = static_cast<uint8_t>(pct_data[23]); // протокол TCP/UDP и тд

                        if (protocol == 1) {  // сделано
                            //ICMP
                            cout << "протокол: ICMP" << '\n';
                            int icmp_ind = 14 + sum;
                            ICMP_m icmp = ICMP_pars(pct_data, icmp_ind);
                            cout << "тип icmp: " << (int)icmp.type_icmp << '\n';
                            cout << "код icmp: " << (int)icmp.code_icmp << '\n';
                            cout << "check_sum: " << icmp.check_sum_icmp << '\n';

                            if (icmp.type_icmp == 0) {
                                cout << "idenf_icmp: " << icmp.idenf_icmp << '\n';
                                cout << "number_icmp: " << icmp.number_icmp << '\n';
                            } else if (icmp.type_icmp  == 5) {
                                cout << "next_adres_icmp: " << icmp.next_adres_icmp << '\n';
                            } else if (icmp.type_icmp == 8) {
                                cout << "idenf_icmp: " << icmp.idenf_icmp << '\n';
                                cout << "number_icmp: " << icmp.number_icmp << '\n';
                            } else if (icmp.type_icmp == 12) {
                                cout << "bait_crash_icmp: " << icmp.bait_crash_icmp << '\n';
                            } else {
                                cout << "ненужная инфа" << '\n';
                            }
                        } else if (protocol == 2) {
                            //IGMP

                        } else if (protocol == 4) {
                            //IPv4

                        } else if (protocol == 6) { //сделано
                            //TCP
                            cout << "protocol: TCP" << '\n';
                            int tcp_ind = 14 + sum;
                            if (tcp_ind + 19 >= pct_header -> caplen) {
                                cout << "нет места под TCP заголовок" << '\n';
                            } else {
                                TCP_m tcp = TCP_pars(pct_data, tcp_ind);
                                cout << "source_port: " << tcp.source_port_tcp << '\n';
                                cout << "destination_port: " << tcp.destination_port_tcp << '\n';
                                cout << "sequence_number: " << tcp.sequence_number_tcp << '\n';
                                cout << "ack_number: " << tcp.ack_number_tcp << '\n';
                                cout << "window_size: " << tcp.window_size_tcp << '\n';
                                cout << "check_sum: " << tcp.check_sum_tcp << '\n';
                                cout << "urgent_pointer: " << tcp.urgent_pointer_tcp << '\n';
                                cout << "len tcp: " << (int)tcp.len_tcp << '\n';
                                cout << "reserve tcp: " << (int)tcp.reserve_tcp << '\n';
                                cout << "flags tcp: " << tcp.flags_tcp << '\n';
                                if (tcp.source_port_tcp == 53 || tcp.destination_port_tcp == 53) {
                                    int dns_header_ind = tcp_ind + 20;
                                    DNS_m_header dns_header = DNS_header_pars(pct_data, dns_header_ind);
                                    cout << "ID_dns_header: " << dns_header.ID_dns_header << '\n';
                                    cout << "flags_dns_header: " << dns_header.flags_dns_header << '\n';
                                    cout << "QDCOUNT_dns_header: " << dns_header.QDCOUNT_dns_header << '\n';
                                    cout << "ANCOUNT_dns_header: " << dns_header.ANCOUNT_dns_header << '\n';
                                    cout << "NSCOUNT_dns_header: " << dns_header.NSCOUNT_dns_header << '\n';
                                    cout << "ARCOUNT_dns_header: " << dns_header.ARCOUNT_dns_header << '\n';
                                    bool qr = (dns_header.flags_dns_header >> 15) & 1;
                                    cout << "qr: " << qr << '\n';
                                    uint8_t opcode = (dns_header.flags_dns_header >> 11) & 0x0F;
                                    cout << "opcode: " << (int)opcode << '\n';
                                    bool TC = (dns_header.flags_dns_header >> 9) & 1;
                                    cout << "TC: " << TC << '\n';
                                    uint8_t rcode = dns_header.flags_dns_header & 0x0F;
                                    cout << "rcode: " << (int)rcode << '\n';
                                    cout << "=== FINISH DNS HEADER ===" << '\n';

                                    int dns_question_ind = dns_header_ind + 12;
                                    DNS_m_question dns_question = DNS_question(pct_data, dns_question_ind);
                                    cout << "=== START DNS QUESTION ===" << '\n';
                                    cout << "email: ";
                                    for (auto &c : dns_question.names_dns_question) {
                                        cout << c << '.';
                                    }
                                    cout << '\n';
                                    cout << "type_dns_question: " << dns_question.type_dns_question << '\n';
                                    cout << "class_dns_question: " << dns_question.class_dns_question << '\n';
                                    cout << "=== FINISH DNS QUESTION ===" << '\n';

                                    if (dns_header.ANCOUNT_dns_header > 0) {
                                        cout << "=== START DNS ANSWER ===" << '\n';
                                        int dns_answer_ind = dns_question.last_ind_question;
                                        for (int i = 0; i < dns_header.ANCOUNT_dns_header; i++) {
                                            cout << "      запись номер " << i + 1 << '\n';
                                            DNS_m_answer dns_answer = DNS_answer(pct_data, dns_answer_ind);
                                            cout << "name_dns_answer: " << dns_answer.name_dns_answer << '\n';
                                            cout << "type_dns_answer: " << dns_answer.type_dns_answer << '\n';
                                            cout << "class_dns_answer: " << dns_answer.class_dns_answer << '\n';
                                            cout << "TTL_dns_answer: " << dns_answer.TTL_dns_answer << '\n';
                                            cout << "RDL_dns_answer: " << dns_answer.RDL_dns_answer << '\n';
                                            cout << "rdata_dns_answer: ";
                                            for (int j = 0; j < dns_answer.RDL_dns_answer; j++) {
                                                cout << hex << setw(2) << setfill('0') << (int)(dns_answer.rdata_dns_answer[j]) << (j < dns_answer.RDL_dns_answer - 1 ? ":" : "");
                                            }
                                            cout << dec << '\n';
                                            dns_answer_ind = dns_answer.last_ind_dns_answer;
                                        }
                                        cout << "=== FINISH DNS ANSWER ===" << '\n';
                                    } else {
                                        cout << "нет места под Answer" << '\n';
                                    }
                                }
                            }
                        } else if (protocol == 8) {
                            //EGP

                        } else if (protocol == 17) { // сделано
                            //UDP
                            cout << "протокол: UDP" << '\n';
                            int udp_ind = 14 + sum;
                            if (udp_ind + 7 < pct_header -> caplen) {
                                UDP_m udp = UDP_pars(pct_data, udp_ind);
                                cout << "source_port: " << (int)udp.source_port_udp << '\n';
                                cout << "destination_port: " << (int)udp.destination_port_udp << '\n';
                                cout << "len: " << (int)udp.len_udp << '\n';
                                cout << "check_sum: " << (int)udp.check_sum_udp << '\n';

                                if (udp.source_port_udp == 53 || udp.destination_port_udp == 53) {
                                    cout << "=== START DNS HEADER ===" << '\n';
                                    int dns_header_ind = udp_ind + 8;
                                    DNS_m_header dns_header = DNS_header_pars(pct_data, dns_header_ind);
                                    cout << "ID_dns_header: " << dns_header.ID_dns_header << '\n';
                                    cout << "flags_dns_header: " << dns_header.flags_dns_header << '\n';
                                    cout << "QDCOUNT_dns_header: " << dns_header.QDCOUNT_dns_header << '\n';
                                    cout << "ANCOUNT_dns_header: " << dns_header.ANCOUNT_dns_header << '\n';
                                    cout << "NSCOUNT_dns_header: " << dns_header.NSCOUNT_dns_header << '\n';
                                    cout << "ARCOUNT_dns_header: " << dns_header.ARCOUNT_dns_header << '\n';
                                    bool qr = (dns_header.flags_dns_header >> 15) & 1;
                                    cout << "qr: " << qr << '\n';
                                    uint8_t opcode = (dns_header.flags_dns_header >> 11) & 0x0F;
                                    cout << "opcode: " << (int)opcode << '\n';
                                    bool TC = (dns_header.flags_dns_header >> 9) & 1;
                                    cout << "TC: " << TC << '\n';
                                    uint8_t rcode = dns_header.flags_dns_header & 0x0F;
                                    cout << "rcode: " << (int)rcode << '\n';
                                    cout << "=== FINISH DNS HEADER ===" << '\n';

                                    int dns_question_ind = dns_header_ind + 12;
                                    DNS_m_question dns_question = DNS_question(pct_data, dns_question_ind);
                                    cout << "=== START DNS QUESTION ===" << '\n';
                                    cout << "email: ";
                                    for (auto &c : dns_question.names_dns_question) {
                                        cout << c << '.';
                                    }
                                    cout << '\n';
                                    cout << "type_dns_question: " << dns_question.type_dns_question << '\n';
                                    cout << "class_dns_question: " << dns_question.class_dns_question << '\n';
                                    cout << "=== FINISH DNS QUESTION ===" << '\n';

                                    if (dns_header.ANCOUNT_dns_header > 0) {
                                        cout << "=== START DNS ANSWER ===" << '\n';
                                        int dns_answer_ind = dns_question.last_ind_question;
                                        for (int i = 0; i < dns_header.ANCOUNT_dns_header; i++) {
                                            cout << "      запись номер " << i + 1 << '\n';
                                            DNS_m_answer dns_answer = DNS_answer(pct_data, dns_answer_ind);
                                            cout << "name_dns_answer: " << dns_answer.name_dns_answer << '\n';
                                            cout << "type_dns_answer: " << dns_answer.type_dns_answer << '\n';
                                            cout << "class_dns_answer: " << dns_answer.class_dns_answer << '\n';
                                            cout << "TTL_dns_answer: " << dns_answer.TTL_dns_answer << '\n';
                                            cout << "RDL_dns_answer: " << dns_answer.RDL_dns_answer << '\n';
                                            cout << "rdata_dns_answer: ";
                                            for (int j = 0; j < dns_answer.RDL_dns_answer; j++) {
                                                cout << hex << setw(2) << setfill('0') << (int)(dns_answer.rdata_dns_answer[j]) << (j < dns_answer.RDL_dns_answer - 1 ? ":" : "");
                                            }
                                            cout << dec << '\n';
                                            dns_answer_ind = dns_answer.last_ind_dns_answer;
                                        }
                                        cout << "=== FINISH DNS ANSWER ===" << '\n';
                                    } else {
                                        cout << "нет места под Answer" << '\n';
                                    }
                                }
                            } else {
                                cout <<  "нет места под UDP заголовок" << '\n';
                            }
                        } else if (protocol == 33) {
                            //DCCP

                        } else if (protocol == 41) {
                            //IPv6

                        } else if (protocol == 46) {
                            //RSVP

                        } else if (protocol == 47) {
                            //GRE

                        } else if (protocol == 50) {
                            //ESP

                        } else if (protocol == 51) {
                            //AH

                        } else if (protocol == 58) {
                            //ICMPv6

                        } else if (protocol == 88) {
                            //EIGRP

                        } else if (protocol == 89) {
                            //OSPF

                        } else if (protocol == 103) {
                            //PIM

                        } else if (protocol == 108) {
                            //IPComp

                        } else if (protocol == 112) {
                            //VRRP

                        } else if (protocol == 115) {
                            //L2TP

                        } else if (protocol == 132) {
                            //SCTP

                        } else if (protocol == 136) {
                            //UDP-Lite

                        } else {
                            //неизвестный тип
                        }
                    }

                    cout << "=== FINISH PACKET ===" << '\n' << '\n';
                }
            }
        }
        x = x -> next;
    }

    pcap_freealldevs(x);
    return 0;
}
