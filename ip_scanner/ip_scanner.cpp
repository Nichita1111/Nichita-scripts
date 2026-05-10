#include <iostream>
#include <vector>
#include <string>
#include <thread>
#include <mutex>
#include <fstream>
#include <sstream>
#include <unordered_map>
#include <algorithm>
#include <iomanip>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstdlib>

using namespace std;

mutex data_mtx;
unordered_map<string, string> mac_vendors;
unordered_map<string, string> os_guesses;

struct DeviceInfo {
    string ip;
    string mac;
    string vendor;
    string device_type;
    string os;
    string dev;
};

// We use popen to run ping and trigger ARP requests
void ping_ip(const string& ip) {
    string command = "ping -c 1 -W 1 -w 1 " + ip + " >/dev/null 2>&1";
    system(command.c_str());
}

bool check_port(const string& ip, int port, int timeout_ms) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return false;

    struct sockaddr_in serv_addr;
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(port);
    inet_pton(AF_INET, ip.c_str(), &serv_addr.sin_addr);

    // Set non-blocking
    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);

    int res = connect(sock, (struct sockaddr*)&serv_addr, sizeof(serv_addr));
    if (res < 0) {
        if (errno == EINPROGRESS) {
            fd_set set;
            FD_ZERO(&set);
            FD_SET(sock, &set);
            struct timeval timeout;
            timeout.tv_sec = timeout_ms / 1000;
            timeout.tv_usec = (timeout_ms % 1000) * 1000;

            res = select(sock + 1, nullptr, &set, nullptr, &timeout);
            if (res > 0) {
                int so_error;
                socklen_t len = sizeof(so_error);
                getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &len);
                if (so_error == 0) {
                    close(sock);
                    return true;
                }
            }
        }
    } else if (res == 0) {
        close(sock);
        return true;
    }

    close(sock);
    return false;
}

// Full Nmap OS fingerprinting wrapper (requires root)
string nmap_os_fingerprint(const string& ip) {
    string command = "nmap -O --osscan-limit --max-os-tries 1 -T5 " + ip + " 2>/dev/null";
    FILE* pipe = popen(command.c_str(), "r");
    if (!pipe) return "Unknown";
    
    char buffer[256];
    string os_guess = "";
    string running_guess = "";
    
    while (fgets(buffer, sizeof(buffer), pipe) != nullptr) {
        string line(buffer);
        if (line.find("OS details: ") != string::npos) {
            os_guess = line.substr(line.find("OS details: ") + 12);
            os_guess.erase(os_guess.find_last_not_of(" \n\r\t") + 1);
        } else if (line.find("Running: ") != string::npos && running_guess.empty()) {
            running_guess = line.substr(line.find("Running: ") + 9);
            running_guess.erase(running_guess.find_last_not_of(" \n\r\t") + 1);
        } else if (line.find("Aggressive OS guesses: ") != string::npos && os_guess.empty()) {
            os_guess = line.substr(line.find("Aggressive OS guesses: ") + 23);
            os_guess.erase(os_guess.find_last_not_of(" \n\r\t") + 1);
            if (os_guess.find(",") != string::npos) {
                os_guess = os_guess.substr(0, os_guess.find(","));
            }
        }
    }
    pclose(pipe);
    
    if (!os_guess.empty()) return os_guess;
    if (!running_guess.empty()) return running_guess;
    return "Unknown / Stealth";
}

// Function that performs OS fingerprinting
void fingerprint_os(const string& ip, bool is_root) {
    string guess = "Unknown / Stealth";
    
    if (is_root) {
        guess = nmap_os_fingerprint(ip);
    } else {
        bool p22 = check_port(ip, 22, 600);
        bool p135 = check_port(ip, 135, 600);
        bool p139 = check_port(ip, 139, 600);
        bool p445 = check_port(ip, 445, 600);
        bool p3389 = check_port(ip, 3389, 600);
        bool p80 = check_port(ip, 80, 600);
        bool p443 = check_port(ip, 443, 600);
        
        if (p135 || p139 || p445 || p3389) {
            guess = "Windows";
        } else if (p22) {
            guess = "Linux / macOS";
        } else if (p80 || p443) {
            guess = "IoT / Router / Web";
        }
    }
    
    lock_guard<mutex> lock(data_mtx);
    os_guesses[ip] = guess;
}

void load_oui_database() {
    ifstream oui_file("/usr/share/hwdata/oui.txt");
    if (!oui_file.is_open()) return;
    
    string line;
    while (getline(oui_file, line)) {
        if (line.find("(hex)") != string::npos) {
            string mac_prefix = line.substr(0, 8);
            size_t org_pos = line.find("\t\t");
            if (org_pos != string::npos) {
                string org = line.substr(org_pos + 2);
                org.erase(org.find_last_not_of(" \n\r\t") + 1);
                mac_vendors[mac_prefix] = org;
            }
        }
    }
}

string get_vendor(const string& mac) {
    if (mac.length() < 8) return "Unknown";
    string prefix = mac.substr(0, 8);
    for (char& c : prefix) {
        if (c == ':') c = '-';
        c = toupper(c);
    }
    
    auto it = mac_vendors.find(prefix);
    if (it != mac_vendors.end()) {
        return it->second;
    }
    return "Unknown Vendor";
}

string guess_device_type(string vendor) {
    string v = vendor;
    for (char& c : v) c = toupper(c);
    
    if (v.find("APPLE") != string::npos) return "Apple Device";
    if (v.find("SAMSUNG") != string::npos) return "Samsung Device";
    if (v.find("XIAOMI") != string::npos || v.find("HUAWEI") != string::npos || v.find("ONEPLUS") != string::npos || 
        v.find("MOTOROLA") != string::npos || v.find("OPPO") != string::npos || v.find("VIVO") != string::npos || 
        v.find("GOOGLE") != string::npos) return "Smartphone/Tablet";
    
    if (v.find("TP-LINK") != string::npos || v.find("CISCO") != string::npos || v.find("NETGEAR") != string::npos || 
        v.find("UBIQUITI") != string::npos || v.find("D-LINK") != string::npos || v.find("ASUS") != string::npos || 
        v.find("FIBERHOME") != string::npos || v.find("ZTE") != string::npos || v.find("ARUBA") != string::npos || 
        v.find("MIKROTIK") != string::npos || v.find("KEENETIC") != string::npos) return "Router/Network Gear";
    
    if (v.find("ESPRESSIF") != string::npos || v.find("TUYA") != string::npos || v.find("RASPBERRY") != string::npos || 
        v.find("TEXAS INSTRUMENTS") != string::npos || v.find("MICROCHIP") != string::npos || v.find("AMAZON") != string::npos) return "IoT/Smart Home";
    
    if (v.find("INTEL") != string::npos || v.find("REALTEK") != string::npos || v.find("DELL") != string::npos || 
        v.find("HEWLETT PACKARD") != string::npos || v.find("LENOVO") != string::npos || v.find("ACER") != string::npos || 
        v.find("GIGA-BYTE") != string::npos || v.find("MICRO-STAR") != string::npos || v.find("MSI") != string::npos || 
        v.find("ASROCK") != string::npos) return "PC/Laptop";
    
    if (v.find("SONY") != string::npos || v.find("NINTENDO") != string::npos || v.find("MICROSOFT") != string::npos) return "Console/PC";
    if (v.find("LG ") != string::npos || v.find("TCL") != string::npos || v.find("HISENSE") != string::npos || v.find("ROKU") != string::npos) return "Smart TV";
    
    if (v.find("UNKNOWN") != string::npos) return "Mobile/Privacy MAC";
    
    return "Other Device";
}

bool get_local_subnet(uint32_t& ip_addr, uint32_t& netmask, string& interface_name, string& local_ip_str) {
    struct ifaddrs *interfaces = nullptr;
    struct ifaddrs *ifa = nullptr;
    
    if (getifaddrs(&interfaces) == -1) {
        perror("getifaddrs");
        return false;
    }
    
    bool found = false;
    for (ifa = interfaces; ifa != nullptr; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == nullptr) continue;
        
        if (ifa->ifa_addr->sa_family == AF_INET) {
            string iface_name = ifa->ifa_name;
            if (iface_name != "lo" && iface_name.find("docker") == string::npos && iface_name.find("veth") == string::npos) {
                struct sockaddr_in* addr = (struct sockaddr_in*)ifa->ifa_addr;
                struct sockaddr_in* mask = (struct sockaddr_in*)ifa->ifa_netmask;
                
                ip_addr = ntohl(addr->sin_addr.s_addr);
                netmask = ntohl(mask->sin_addr.s_addr);
                
                char ip_str[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &(addr->sin_addr), ip_str, INET_ADDRSTRLEN);
                local_ip_str = ip_str;
                interface_name = iface_name;
                
                found = true;
                break;
            }
        }
    }
    
    freeifaddrs(interfaces);
    return found;
}

string uint32_to_ip(uint32_t ip) {
    struct in_addr addr;
    addr.s_addr = htonl(ip);
    return string(inet_ntoa(addr));
}

int main() {
    bool is_root = (geteuid() == 0);
    
    cout << "=== Advanced Local IP Scanner (Nmap Engine Integration) ===" << endl;
    if (is_root) {
        cout << "[*] Running as root: Full Nmap OS Fingerprinting ENABLED." << endl;
    } else {
        cout << "[!] Running as normal user: Falling back to fast TCP port scan for OS detection." << endl;
        cout << "[!] For accurate Nmap OS Fingerprinting, run this program with 'sudo'." << endl;
    }
    cout << endl;
    
    uint32_t local_ip = 0;
    uint32_t netmask = 0;
    string interface_name;
    string local_ip_str;
    
    if (!get_local_subnet(local_ip, netmask, interface_name, local_ip_str)) {
        cerr << "Failed to detect local subnet." << endl;
        return 1;
    }
    
    cout << "[+] Loading OUI database for MAC vendors..." << endl;
    load_oui_database();
    
    uint32_t network_addr = local_ip & netmask;
    uint32_t broadcast_addr = network_addr | (~netmask);
    
    cout << "Detected Interface: " << interface_name << endl;
    cout << "Local IP: " << local_ip_str << endl;
    cout << "Scanning Network: " << uint32_to_ip(network_addr) << " - " << uint32_to_ip(broadcast_addr) << endl;
    cout << "Sending probe packets to trigger ARP responses... (Phase 1)" << endl;
    
    vector<thread> threads;
    
    for (uint32_t ip = network_addr + 1; ip < broadcast_addr; ++ip) {
        string ip_str = uint32_to_ip(ip);
        if (ip_str == local_ip_str) continue; // Skip ourselves
        
        threads.push_back(thread(ping_ip, ip_str));
        
        if (threads.size() >= 100) {
            for (auto& t : threads) {
                if (t.joinable()) t.join();
            }
            threads.clear();
        }
    }
    
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
    
    this_thread::sleep_for(chrono::seconds(1));
    
    cout << "[+] Parsing ARP cache for discovered devices..." << endl;
    
    ifstream arp_file("/proc/net/arp");
    if (!arp_file.is_open()) {
        cerr << "Failed to read ARP cache." << endl;
        return 1;
    }
    
    string line;
    getline(arp_file, line); // skip header
    
    vector<DeviceInfo> discovered_devices;
    
    while (getline(arp_file, line)) {
        istringstream iss(line);
        string ip, hw_type, flags, hw_addr, mask, dev;
        if (iss >> ip >> hw_type >> flags >> hw_addr >> mask >> dev) {
            if (dev == interface_name && hw_addr != "00:00:00:00:00:00") {
                if (flags != "0x0") {
                    DeviceInfo info;
                    info.ip = ip;
                    info.mac = hw_addr;
                    info.dev = dev;
                    info.vendor = get_vendor(hw_addr);
                    info.device_type = guess_device_type(info.vendor);
                    
                    if (info.vendor.length() > 25) {
                        info.vendor = info.vendor.substr(0, 22) + "...";
                    }
                    discovered_devices.push_back(info);
                }
            }
        }
    }
    
    if (is_root) {
        cout << "[+] Performing Nmap OS fingerprinting on " << discovered_devices.size() << " hosts... (Phase 2 - This may take 10-20 seconds)" << endl;
    } else {
        cout << "[+] Performing fast TCP fingerprinting on " << discovered_devices.size() << " hosts... (Phase 2)" << endl;
    }
    
    vector<thread> fp_threads;
    for (const auto& device : discovered_devices) {
        fp_threads.push_back(thread(fingerprint_os, device.ip, is_root));
    }
    for (auto& t : fp_threads) {
        if (t.joinable()) t.join();
    }
    
    cout << "\n";
    cout << left << setw(18) << "IP Address" 
         << setw(20) << "MAC Address" 
         << setw(30) << "Vendor" 
         << setw(25) << "Device Type" 
         << "OS Guess" << endl;
    cout << string(125, '-') << endl;
    
    // Print our own machine
    cout << left << setw(18) << local_ip_str 
         << setw(20) << "(This Machine)" 
         << setw(30) << "-" 
         << setw(25) << "PC/Laptop" 
         << "Linux" << endl;
         
    for (const auto& device : discovered_devices) {
        string os = os_guesses[device.ip];
        cout << left << setw(18) << device.ip 
             << setw(20) << device.mac 
             << setw(30) << device.vendor 
             << setw(25) << device.device_type 
             << os << endl;
    }
    
    cout << "\nScan Complete. Found " << discovered_devices.size() + 1 << " active devices." << endl;
    
    return 0;
}
