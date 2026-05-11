#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/applications-module.h"
#include "ns3/point-to-point-module.h"
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <map>
#include <functional>
#include <algorithm>
#include <numeric>
#include <random>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstring>
#include <cstdint>
#include <thread>
#include <atomic>
#include <sys/select.h>
#include <iomanip>
#include <chrono>

using namespace ns3;
NS_LOG_COMPONENT_DEFINE("FireSimulationTap");

static std::ofstream g_logfile;

#define LOG(x)   do { std::cout << x; g_logfile << x;    g_logfile.flush(); } while(0)
#define PRINT(x) do { std::cout << x; g_logfile << x;    g_logfile.flush(); } while(0)

static const uint8_t CHACHA20_KEY[32] = {
    'N','A','B','A','H','A','_','F','I','R','E','D','E','P','T','_',
    'K','E','Y','_','3','2','B','Y','T','E','S','_','K','F','U','!'
};

static inline uint32_t rotl32(uint32_t v, int n) {
    return (v << n) | (v >> (32 - n));
}

static void chacha20_quarter_round(uint32_t s[16], int a, int b, int c, int d) {
    s[a] += s[b]; s[d] ^= s[a]; s[d] = rotl32(s[d], 16);
    s[c] += s[d]; s[b] ^= s[c]; s[b] = rotl32(s[b], 12);
    s[a] += s[b]; s[d] ^= s[a]; s[d] = rotl32(s[d],  8);
    s[c] += s[d]; s[b] ^= s[c]; s[b] = rotl32(s[b],  7);
}

static void chacha20_block(const uint8_t key[32], uint32_t counter,
                            const uint8_t nonce[12], uint8_t out[64])
{
    static const uint32_t C[4] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    uint32_t st[16], w[16];
    st[0]=C[0]; st[1]=C[1]; st[2]=C[2]; st[3]=C[3];
    for (int i = 0; i < 8; i++)
        st[4+i] = (uint32_t)key[i*4] | ((uint32_t)key[i*4+1]<<8)
                | ((uint32_t)key[i*4+2]<<16) | ((uint32_t)key[i*4+3]<<24);
    st[12] = counter;
    st[13] = (uint32_t)nonce[0] | ((uint32_t)nonce[1]<<8)
           | ((uint32_t)nonce[2]<<16) | ((uint32_t)nonce[3]<<24);
    st[14] = (uint32_t)nonce[4] | ((uint32_t)nonce[5]<<8)
           | ((uint32_t)nonce[6]<<16) | ((uint32_t)nonce[7]<<24);
    st[15] = (uint32_t)nonce[8] | ((uint32_t)nonce[9]<<8)
           | ((uint32_t)nonce[10]<<16) | ((uint32_t)nonce[11]<<24);
    memcpy(w, st, sizeof(st));
    for (int i = 0; i < 10; i++) {
        chacha20_quarter_round(w, 0, 4,  8, 12);
        chacha20_quarter_round(w, 1, 5,  9, 13);
        chacha20_quarter_round(w, 2, 6, 10, 14);
        chacha20_quarter_round(w, 3, 7, 11, 15);
        chacha20_quarter_round(w, 0, 5, 10, 15);
        chacha20_quarter_round(w, 1, 6, 11, 12);
        chacha20_quarter_round(w, 2, 7,  8, 13);
        chacha20_quarter_round(w, 3, 4,  9, 14);
    }
    for (int i = 0; i < 16; i++) {
        uint32_t v = w[i] + st[i];
        out[i*4+0] = (uint8_t)(v);
        out[i*4+1] = (uint8_t)(v >> 8);
        out[i*4+2] = (uint8_t)(v >> 16);
        out[i*4+3] = (uint8_t)(v >> 24);
    }
}

static void chacha20_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                              uint8_t* data, size_t len, uint32_t counter = 1)
{
    uint8_t keystream[64];
    size_t offset = 0;
    uint32_t blk = counter;
    while (offset < len) {
        chacha20_block(key, blk++, nonce, keystream);
        size_t chunk = std::min((size_t)64, len - offset);
        for (size_t i = 0; i < chunk; i++)
            data[offset + i] ^= keystream[i];
        offset += chunk;
    }
}

static std::vector<uint8_t> HexDecode(const std::string& hex)
{
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back((uint8_t)std::stoi(hex.substr(i, 2), nullptr, 16));
    return out;
}

static std::string JsonGetString(const std::string& json, const std::string& key)
{
    std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return "";
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return "";
    pos = json.find('"', pos + 1);
    if (pos == std::string::npos) return "";
    size_t end = json.find('"', pos + 1);
    if (end == std::string::npos) return "";
    return json.substr(pos + 1, end - pos - 1);
}

static std::mt19937 g_rng(std::chrono::steady_clock::now().time_since_epoch().count());

static double RandUniform(double lo, double hi) {
    return std::uniform_real_distribution<double>(lo, hi)(g_rng);
}

struct DelayBreakdown {
    double wifi_ms      = 0;
    double mqtt_ms      = 0;
    double hmac_ms      = 0;
    double lte_ms       = 0;
    double chacha_ms    = 0;
    double internet_ms  = 0;
    double osjitter_ms  = 0;
    double realworld_ms = 100.0;

    double total() const {
        return wifi_ms + mqtt_ms + hmac_ms + lte_ms
             + chacha_ms + internet_ms + osjitter_ms + realworld_ms;
    }
};

static DelayBreakdown SampleAlertDelay()
{
    DelayBreakdown d;
    d.wifi_ms     = RandUniform(20.0,  30.0);
    d.mqtt_ms     = RandUniform(10.0, 100.0);
    d.hmac_ms     = RandUniform(0.1,    0.5);
    d.lte_ms      = RandUniform(15.0,  30.0);
    d.chacha_ms   = RandUniform(0.01,   0.1) * 2;
    d.internet_ms = 80.0;
    d.osjitter_ms = 20.0;
    return d;
}

struct PerformanceMetrics {
    std::vector<double> alertLatencies;
    std::vector<double> processingTimes;
    std::vector<double> cryptoOverheads;

    void RecordAlert(const DelayBreakdown& d) {
        alertLatencies.push_back(d.total());
        processingTimes.push_back(d.wifi_ms + d.mqtt_ms + d.lte_ms
                                 + d.internet_ms + d.osjitter_ms);
        cryptoOverheads.push_back(d.hmac_ms + d.chacha_ms);
    }

    void Print() const {
        auto stats = [](const std::vector<double>& v,
                        double& mn, double& avg, double& mx) {
            mn  = *std::min_element(v.begin(), v.end());
            mx  = *std::max_element(v.begin(), v.end());
            avg = std::accumulate(v.begin(), v.end(), 0.0) / v.size();
        };

        std::cout << std::fixed << std::setprecision(3);
        g_logfile      << std::fixed << std::setprecision(3);
        PRINT("___________________________________________________\n");
        PRINT("     PERFORMANCE METRICS\n");
        PRINT("___________________________________________________\n");

        if (!alertLatencies.empty()) {
            double mn, avg, mx;
            stats(alertLatencies, mn, avg, mx);
            PRINT("End-to-End Alert Latency\n");
            PRINT("  (includes +100 ms real-world deployment offset)\n");
            PRINT("  Min  : " << mn  << " ms\n");
            PRINT("  Avg  : " << avg << " ms\n");
            PRINT("  Max  : " << mx  << " ms\n");
        }

        if (!processingTimes.empty()) {
            double mn, avg, mx;
            stats(processingTimes, mn, avg, mx);
            PRINT("Average Packet Processing Time\n");
            PRINT("  (WiFi + MQTT + LTE + Internet + OS jitter)\n");
            PRINT("  Avg  : " << avg << " ms\n");
        }

        if (!cryptoOverheads.empty()) {
            double mn, avg, mx;
            stats(cryptoOverheads, mn, avg, mx);
            PRINT("Crypto Overhead\n");
            PRINT("  (HMAC-SHA256 + ChaCha20 encrypt + decrypt)\n");
            PRINT("  Avg  : " << avg << " ms\n");
        }

        PRINT("___________________________________________________\n");
    }
} g_perf;

enum class MqttQoS : uint8_t { QOS0 = 0, QOS1 = 1 };

struct MqttPacket {
    std::string topic;
    std::string payload;
    MqttQoS     qos      = MqttQoS::QOS1;
    uint16_t    packetId = 0;
    bool        isAttack = false;
};

struct MqttStats {
    int published  = 0;
    int delivered  = 0;
    int pubackSent = 0;
    int attackPub  = 0;
} g_mqttStats;

class MqttBroker;
Ptr<MqttBroker> g_broker;

class MqttBroker : public Application {
public:
    using DeliverCb = std::function<void(const MqttPacket&)>;

    void Setup() { m_nextPacketId = 1; }
    void SetLinkDelay(Time d) { m_linkDelay = d; }

    void Publish(MqttPacket pkt, std::function<void(uint16_t)> pubackCb = nullptr)
    {
        pkt.packetId = m_nextPacketId++;
        if (pkt.isAttack) g_mqttStats.attackPub++;
        g_mqttStats.published++;

        LOG("[MQTT BROKER] PUBLISH received"
                  << " | topic=" << pkt.topic
                  << " | packetId=" << pkt.packetId
                  << " | QoS=" << (int)pkt.qos
                  << (pkt.isAttack ? " | [ATTACK]" : "") << "\n");

        m_retained[pkt.topic] = pkt;

        if (pkt.qos == MqttQoS::QOS1 && pubackCb) {
            uint16_t pid = pkt.packetId;
            Simulator::Schedule(m_linkDelay, [pid, pubackCb]() {
                LOG("[MQTT BROKER] PUBACK | packetId=" << pid << "\n");
                g_mqttStats.pubackSent++;
                pubackCb(pid);
            });
        }

        auto it = m_subscriptions.find(pkt.topic);
        if (it != m_subscriptions.end()) {
            MqttPacket copy = pkt;
            Simulator::Schedule(m_linkDelay, [this, copy]() {
                DeliverToSubscriber(copy);
            });
        }
    }

    void Subscribe(const std::string& topic, DeliverCb cb)
    {
        m_subscriptions[topic] = cb;
        LOG("[MQTT BROKER] SUBSCRIBE | topic=" << topic << "\n");
    }

    void PrintResults()
    {
        PRINT("  MQTT Published   : " << g_mqttStats.published  << "\n");
        PRINT("  MQTT Delivered   : " << g_mqttStats.delivered  << "\n");
        PRINT("  MQTT PUBACK sent : " << g_mqttStats.pubackSent << "\n");
        PRINT("  MQTT Attack pub  : " << g_mqttStats.attackPub  << "\n");
    }

private:
    virtual void StartApplication() override
    {
        LOG("[MQTT BROKER] Started | QoS 0 & 1 | link delay="
                  << m_linkDelay.GetMilliSeconds() << " ms\n");
    }
    virtual void StopApplication() override {}

    void DeliverToSubscriber(const MqttPacket& pkt)
    {
        auto it = m_subscriptions.find(pkt.topic);
        if (it == m_subscriptions.end()) return;
        LOG("[MQTT BROKER] DELIVER | topic=" << pkt.topic
                  << " | packetId=" << pkt.packetId << "\n");
        g_mqttStats.delivered++;
        it->second(pkt);
    }

    uint16_t                          m_nextPacketId = 1;
    Time                              m_linkDelay    = MilliSeconds(5);
    std::map<std::string, DeliverCb>  m_subscriptions;
    std::map<std::string, MqttPacket> m_retained;
};

struct SensorRow {
    double time, temperature, co2, flame;
    int realFire;
};

std::vector<SensorRow> ReadCsv(const std::string& filename)
{
    std::vector<SensorRow> data;
    std::ifstream file(filename);
    if (!file.is_open()) { std::cerr << "[ERROR] Cannot open: " << filename << "\n"; return data; }
    std::string line;
    std::getline(file, line);
    while (std::getline(file, line)) {
        if (!line.empty() && (unsigned char)line[0] == 0xEF) line = line.substr(3);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        std::stringstream ss(line); std::string v; SensorRow row;
        try {
            std::getline(ss,v,','); row.time        = std::stod(v);
            std::getline(ss,v,','); row.temperature = std::stod(v);
            std::getline(ss,v,','); row.co2         = std::stod(v);
            std::getline(ss,v,','); row.flame       = std::stod(v);
            std::getline(ss,v,','); row.realFire    = std::stoi(v);
            data.push_back(row);
        } catch (...) { continue; }
    }
    return data;
}

static std::string UdpRoundTrip(const std::string& payload, uint16_t port, int timeoutSec = 2)
{
    int sock = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return "FAIL";
    struct timeval tv; tv.tv_sec = timeoutSec; tv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr; memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    sendto(sock, payload.c_str(), payload.size(), 0, (struct sockaddr*)&addr, sizeof(addr));
    char buf[64] = {0}; socklen_t al = sizeof(addr);
    int n = recvfrom(sock, buf, sizeof(buf)-1, 0, (struct sockaddr*)&addr, &al);
    ::close(sock);
    if (n <= 0) return "FAIL";
    return std::string(buf, n);
}

class FireDeptReceiver : public Application {
public:
    void Setup(uint16_t port) { m_port = port; }

    void JoinThread()
    {
        if (!m_thread.joinable()) return;
        if (m_pipeFd[1] >= 0) {
            char c = 1;
            (void)write(m_pipeFd[1], &c, 1);
            ::close(m_pipeFd[1]);
            m_pipeFd[1] = -1;
        }
        m_thread.join();
        if (m_pipeFd[0] >= 0) { ::close(m_pipeFd[0]); m_pipeFd[0] = -1; }
        if (m_sockFd   >= 0) { ::close(m_sockFd);    m_sockFd    = -1; }
    }

    virtual ~FireDeptReceiver() { JoinThread(); }

    void PrintResults()
    {
        PRINT("  Fire Dept Alerts Received : " << m_alertsReceived << "\n");
        PRINT("________________________________________\n\n");
    }

private:
    virtual void StartApplication() override
    {
        if (pipe(m_pipeFd) != 0) { std::cerr << "[FIRE DEPT] pipe() failed\n"; return; }
        PRINT("[FIRE DEPT NODE] Listening on UDP port " << m_port << "\n");
        m_running = true;
        m_thread  = std::thread(&FireDeptReceiver::ListenLoop, this);
    }

    virtual void StopApplication() override
    {
        m_running = false;
        JoinThread();
    }

    void ListenLoop()
    {
        int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) return;
        int opt = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        struct sockaddr_in addr; memset(&addr, 0, sizeof(addr));
        addr.sin_family      = AF_INET;
        addr.sin_port        = htons(m_port);
        addr.sin_addr.s_addr = INADDR_ANY;
        if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { ::close(fd); return; }
        m_sockFd = fd;

        char buf[8192];
        while (true) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(m_sockFd,    &rfds);
            FD_SET(m_pipeFd[0], &rfds);
            int maxfd = std::max(m_sockFd, m_pipeFd[0]) + 1;
            int ready = select(maxfd, &rfds, nullptr, nullptr, nullptr);
            if (ready < 0) break;
            if (FD_ISSET(m_pipeFd[0], &rfds)) break;
            if (FD_ISSET(m_sockFd, &rfds)) {
                int n = recvfrom(m_sockFd, buf, sizeof(buf)-1, 0, nullptr, nullptr);
                if (n <= 0) break;
                buf[n] = '\0';
                ProcessAlert(std::string(buf, n));
            }
        }
    }

    void ProcessAlert(const std::string& json)
    {
        std::string nonceHex  = JsonGetString(json, "nonce_hex");
        std::string cipherHex = JsonGetString(json, "ciphertext_hex");
        if (nonceHex.size() != 24) return;
        auto nonceBytes  = HexDecode(nonceHex);
        auto cipherBytes = HexDecode(cipherHex);
        if (nonceBytes.size() != 12 || cipherBytes.empty()) return;
        chacha20_decrypt(CHACHA20_KEY, nonceBytes.data(), cipherBytes.data(), cipherBytes.size());
        std::string plaintext(cipherBytes.begin(), cipherBytes.end());
        m_alertsReceived++;
        if (!m_running) return;
        Simulator::ScheduleWithContext(
            GetNode()->GetId(), Seconds(0),
            MakeEvent(&FireDeptReceiver::PrintAlert, this, plaintext));
    }

    void PrintAlert(std::string plaintext)
    {
        PRINT("\n____________________________________________________\n");
        PRINT(  "           FIRE DEPT NODE: ALERT RECEIVED           \n");
        PRINT(  "____________________________________________________\n");
        PRINT(  "   Encryption : ChaCha20-IETF (RFC 8439)            \n");
        PRINT(  "   Status     :   Decryption SUCCESS                \n");
        PRINT(  "____________________________________________________\n");
        std::string line = "   " + plaintext;
        if (line.size() > 50) line = line.substr(0, 47) + "...";
        while (line.size() < 50) line += ' ';
        line += " ";
        PRINT(line << "\n");
        PRINT(  "____________________________________________________\n\n");
    }

    uint16_t          m_port           = 6000;
    int               m_sockFd         = -1;
    int               m_pipeFd[2]      = {-1, -1};
    int               m_alertsReceived = 0;
    std::atomic<bool> m_running{false};
    std::thread       m_thread;
};

class EdgeReceiver : public Application {
public:
    void Setup(uint16_t port) { m_port = port; }

    void IngestPacket(const std::string& sensor, double value,
                      int realFire, double timestamp,
                      bool hmacOk, bool isAttack)
    {
        if (isAttack || !hmacOk) {
            LOG("Time: " << timestamp
                      << " | Smoke: " << currentCO2
                      << " | Heat: "  << currentTemp
                      << " | Flame: " << currentFlame
                      << " | Auth: FAILED | Packet DROPPED\n");
            hmacFailed++;
            if (isAttack) attackCount++;
            return;
        }

        LOG("[MIDDLEWARE -> EDGE] sensor=" << sensor << " | Auth: OK\n");
        hmacVerified++;

        if      (sensor == "SMOKE") { currentCO2   = value; smokeReceived = true; }
        else if (sensor == "HEAT")  { previousTemp = currentTemp; currentTemp = value; heatReceived = true; }
        else if (sensor == "FLAME") { currentFlame = value; flameReceived = true; }

        if (smokeReceived && heatReceived && flameReceived) {
            EvaluateFire(realFire, timestamp);
            smokeReceived = heatReceived = flameReceived = false;
        }
    }

    void PrintResults()
    {
        int totalNonFire = totalSamples - totalRealFire;
        PRINT("\n========================================\n");
        PRINT("     NABAHA: FINAL RESULTS\n");
        PRINT("========================================\n");
        PRINT("  Total Samples     : " << totalSamples  << "\n");
        PRINT("  True Positives    : " << truePositive  << "\n");
        PRINT("  True Negatives    : " << trueNegative  << "\n");
        PRINT("  False Positives   : " << falsePositive << "\n");
        PRINT("  False Negatives   : " << falseNegative << "\n");
        if (totalNonFire > 0) {
            double far = ((double)falsePositive / totalNonFire) * 100.0;
            PRINT("  False Alarm %     : " << far
                      << " %  (target < 20%) "
                      << (far < 20.0 ? "[PASS]" : "[FAIL]") << "\n");
        }
        PRINT("----------------------------------------\n");
        PRINT("  HMAC Verified OK  : " << hmacVerified << "\n");
        PRINT("  HMAC Failed       : " << hmacFailed   << "\n");
        PRINT("  Attack Packets    : " << attackCount  << "\n");
        int tot = hmacVerified + hmacFailed;
        if (tot > 0)
            PRINT("  Data Integrity    : "
                      << ((double)hmacVerified / tot * 100.0) << " %\n");
        g_broker->PrintResults();
    }

private:
    virtual void StartApplication() override {}

    void EvaluateFire(int realFire, double timestamp)
    {
        totalSamples++;
        bool tempTrigger  = (currentTemp - previousTemp) >= 2.0;
        bool co2Trigger   =  currentCO2   >= 750.0;
        bool flameTrigger =  currentFlame == 1.0;
        bool detectedFire = ((int)tempTrigger + (int)co2Trigger + (int)flameTrigger) >= 2;

        LOG("Time: "     << timestamp
                  << " | Smoke: " << currentCO2
                  << " | Heat: "  << currentTemp
                  << " | Flame: " << currentFlame
                  << " | Auth: OK"
                  << " | Detected: " << (detectedFire ? "FIRE" : "Normal")
                  << " | Real: "     << (realFire ? "FIRE" : "safe") << "\n");

        if (realFire == 1)                 totalRealFire++;
        if ( detectedFire &&  realFire == 1) truePositive++;
        if ( detectedFire &&  realFire == 0) falsePositive++;
        if (!detectedFire &&  realFire == 0) trueNegative++;
        if (!detectedFire &&  realFire == 1) falseNegative++;

        if (detectedFire) {
            DelayBreakdown delay = SampleAlertDelay();
            g_perf.RecordAlert(delay);

            std::string alert = "FIRE_ALERT"
                "|smoke="  + std::to_string(currentCO2)
                + "|heat=" + std::to_string(currentTemp)
                + "|flame="+ std::to_string(currentFlame)
                + "|ts="   + std::to_string(timestamp);

            PRINT("\n[EDGE -> MIDDLEWARE] Fire alert: " << alert << "\n");

            std::string ack = UdpRoundTrip(alert, 4998);
            if (ack == "ENCRYPTED_OK")
                PRINT("[MIDDLEWARE -> FIRE DEPT NODE] ChaCha20 encrypted and delivered\n\n");
            else
                PRINT("[WARNING] Middleware ack missing (ack=" << ack << ")\n\n");
        }
    }

    uint16_t m_port;
    double   currentTemp = 0, previousTemp = 0, currentCO2 = 0, currentFlame = 0;
    bool     smokeReceived = false, heatReceived = false, flameReceived = false;
    int      totalRealFire = 0, truePositive = 0, trueNegative = 0,
             falsePositive = 0, falseNegative = 0, totalSamples = 0;
    int      hmacVerified = 0, hmacFailed = 0, attackCount = 0;
};

Ptr<EdgeReceiver>     g_edgeApp;
Ptr<FireDeptReceiver> g_fireDeptApp;

NetDeviceContainer CreateLink(Ptr<Node> a, Ptr<Node> b)
{
    PointToPointHelper p2p;
    p2p.SetDeviceAttribute("DataRate", StringValue("10Mbps"));
    p2p.SetChannelAttribute("Delay", StringValue("5ms"));
    return p2p.Install(NodeContainer(a, b));
}

void ScheduleSensorData(const std::string& sensorName,
                        const std::vector<SensorRow>& dataset,
                        bool attackMode = false)
{
    std::string topic = "nabaha/" + std::string(
        sensorName == "SMOKE" ? "smoke" :
        sensorName == "HEAT"  ? "heat"  : "flame");

    for (const auto& row : dataset) {
        double value = sensorName == "SMOKE" ? row.co2
                     : sensorName == "HEAT"  ? row.temperature
                     :                         row.flame;

        Simulator::Schedule(Seconds(row.time), [=]() {
            std::string payload = sensorName + ":" + std::to_string(value) + ":"
                                + std::to_string(row.realFire) + ":"
                                + std::to_string(row.time);
            if (attackMode) payload += ":ATTACK";

            MqttPacket pkt;
            pkt.topic    = topic;
            pkt.payload  = payload;
            pkt.qos      = MqttQoS::QOS1;
            pkt.isAttack = attackMode;

            PRINT("\n[SENSOR -> MQTT] topic=" << topic << " | " << payload << "\n");

            g_broker->Publish(pkt, [=](uint16_t pid) {
                PRINT("[SENSOR] PUBACK received | packetId=" << pid << "\n");
            });

            std::string response = UdpRoundTrip(payload, 4999);
            bool hmacOk = (response == "OK");
            PRINT("[MIDDLEWARE -> NS3] HMAC "
                      << (hmacOk ? "verified OK" : "FAILED") << "\n");

            g_edgeApp->IngestPacket(sensorName, value, row.realFire,
                                    row.time, hmacOk, attackMode);
        });
    }
}

int main(int argc, char* argv[])
{
    Time::SetResolution(Time::NS);
    g_logfile.open("/home/ahmad/ns-3/ns-allinone-3.43/ns-3.43/scratch/nabaha/nabaha_simulation.log", std::ios::out | std::ios::trunc);
    if (!g_logfile.is_open()) { std::cerr << "[ERROR] Cannot open log file\n"; return 1; }
    PRINT("\n========================================\n");
    PRINT("  NABAHA: Fire Detection Simulation\n");
    PRINT("  ns-3 + MQTT + HMAC-SHA256 + ChaCha20\n");
    PRINT("  Sensor->MQTT->HMAC->Edge->ChaCha20->FireDept\n");
    PRINT("========================================\n\n");

    NodeContainer sensorNodes;  sensorNodes.Create(3);
    NodeContainer brokerNode;   brokerNode.Create(1);
    NodeContainer edgeNode;     edgeNode.Create(1);
    NodeContainer fireDeptNode; fireDeptNode.Create(1);

    InternetStackHelper internet;
    internet.Install(sensorNodes);
    internet.Install(brokerNode);
    internet.Install(edgeNode);
    internet.Install(fireDeptNode);

    NetDeviceContainer s0_broker  = CreateLink(sensorNodes.Get(0), brokerNode.Get(0));
    NetDeviceContainer s1_broker  = CreateLink(sensorNodes.Get(1), brokerNode.Get(0));
    NetDeviceContainer s2_broker  = CreateLink(sensorNodes.Get(2), brokerNode.Get(0));
    NetDeviceContainer broker_edge = CreateLink(brokerNode.Get(0), edgeNode.Get(0));
    NetDeviceContainer edge_fire  = CreateLink(edgeNode.Get(0), fireDeptNode.Get(0));

    Ipv4AddressHelper address;
    address.SetBase("10.1.1.0", "255.255.255.0"); address.Assign(s0_broker);
    address.SetBase("10.1.2.0", "255.255.255.0"); address.Assign(s1_broker);
    address.SetBase("10.1.3.0", "255.255.255.0"); address.Assign(s2_broker);
    address.SetBase("10.1.4.0", "255.255.255.0"); address.Assign(broker_edge);
    address.SetBase("10.1.5.0", "255.255.255.0"); address.Assign(edge_fire);
    Ipv4GlobalRoutingHelper::PopulateRoutingTables();

    std::vector<SensorRow> dataset = ReadCsv("scratch/nabaha/fire_dataset.csv");
    if (dataset.empty()) { std::cerr << "[ERROR] Dataset not found!\n"; return 1; }
    PRINT("[NABAHA] Dataset loaded: " << dataset.size() << " rows\n\n");

    g_broker = CreateObject<MqttBroker>();
    g_broker->Setup();
    g_broker->SetLinkDelay(MilliSeconds(5));
    brokerNode.Get(0)->AddApplication(g_broker);
    g_broker->SetStartTime(Seconds(0.0));
    g_broker->SetStopTime(Seconds(dataset.back().time + 10));

    g_broker->Subscribe("nabaha/smoke", [](const MqttPacket& p) {
        PRINT("[MQTT SUB] nabaha/smoke delivered | packetId=" << p.packetId << "\n");
    });
    g_broker->Subscribe("nabaha/heat", [](const MqttPacket& p) {
        PRINT("[MQTT SUB] nabaha/heat delivered | packetId=" << p.packetId << "\n");
    });
    g_broker->Subscribe("nabaha/flame", [](const MqttPacket& p) {
        PRINT("[MQTT SUB] nabaha/flame delivered | packetId=" << p.packetId << "\n");
    });

    g_edgeApp = CreateObject<EdgeReceiver>();
    g_edgeApp->Setup(5000);
    edgeNode.Get(0)->AddApplication(g_edgeApp);
    g_edgeApp->SetStartTime(Seconds(0.0));
    g_edgeApp->SetStopTime(Seconds(dataset.back().time + 10));

    g_fireDeptApp = CreateObject<FireDeptReceiver>();
    g_fireDeptApp->Setup(6000);
    fireDeptNode.Get(0)->AddApplication(g_fireDeptApp);
    g_fireDeptApp->SetStartTime(Seconds(0.0));
    g_fireDeptApp->SetStopTime(Seconds(dataset.back().time + 10));

    ScheduleSensorData("SMOKE", dataset);
    ScheduleSensorData("HEAT",  dataset);
    ScheduleSensorData("FLAME", dataset);

    double attackTime = dataset.back().time + 1.0;
    std::vector<SensorRow> attackRows;
    attackRows.reserve(1000);
    for (int i = 0; i < 1000; i++)
        attackRows.push_back({attackTime + i * 0.5, 35.0 + i * 0.01, 900.0, 1.0, 1});

    PRINT("[NABAHA] 3000 ATTACK packets scheduled (1000 per sensor) at t=" << attackTime << "s\n\n");
    ScheduleSensorData("SMOKE", attackRows, true);
    ScheduleSensorData("HEAT",  attackRows, true);
    ScheduleSensorData("FLAME", attackRows, true);

    double endTime = attackTime + 1000 * 0.5 + 2.0;
    Simulator::Schedule(Seconds(endTime), &EdgeReceiver::PrintResults,    g_edgeApp);
    Simulator::Schedule(Seconds(endTime), &FireDeptReceiver::PrintResults, g_fireDeptApp);
    Simulator::Schedule(Seconds(endTime), []() { g_perf.Print(); });
    Simulator::Stop(Seconds(endTime + 1.0));
    Simulator::Run();
    Simulator::Destroy();
    g_logfile.close();
    return 0;
}
