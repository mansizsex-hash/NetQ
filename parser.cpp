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
                for (int h = 0; h < 10; h++) {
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
                    cout << type << '\n';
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

                        cout << "Protocol: " << (int)protocol << '\n';
                        if (protocol == 1) {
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

                        } else if (protocol == 6) {
                            //TCP

                        } else if (protocol == 8) {
                            //EGP

                        } else if (protocol == 17) {
                            //UDP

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

                    cout << '\n\n\n\n';
                }
            }
        }
        x = x -> next;
    }

    pcap_freealldevs(x);
    return 0;
}
