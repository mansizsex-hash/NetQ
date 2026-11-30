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
#include<bits/stdc++.h>

using namespace std;
using ll = long long;
const int inf = 1e9+7;

//g++ parser.cpp -o parser -lpcap

int main() {
    std::ios_base::sync_with_stdio(0);
    std::cin.tie(0);
    std::cout.tie(0);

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

                cout << '\n';
                int type = (int)(pct_data[12] << 8) | (int)pct_data[13]; //интернет тип/протокол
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
                }
            }
        }
        x = x -> next;
    }

    pcap_freealldevs(x);
    return 0;
}
