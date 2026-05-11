#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/applications-module.h"
#include "ns3/point-to-point-module.h"
#include <fstream>
#include <sstream>
#include <vector>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE ("FireSimulation");

struct SensorRow {
    double time;
    double temperature;
    double co2;
    double flame;
    int realFire;
};

std::vector<SensorRow> ReadCsv(std::string filename)
{
    std::vector<SensorRow> data;
    std::ifstream file(filename);
    std::string line;

    std::getline(file, line); // skip header

    while (std::getline(file, line))
    {
        std::stringstream ss(line);
        std::string value;
        SensorRow row;

        std::getline(ss, value, ',');
        row.time = std::stod(value);

        std::getline(ss, value, ',');
        row.temperature = std::stod(value);

        std::getline(ss, value, ',');
        row.co2 = std::stod(value);

        std::getline(ss, value, ',');
        row.flame = std::stod(value);

        std::getline(ss, value, ',');
        row.realFire = std::stoi(value);

        data.push_back(row);
    }

    return data;
}

class EdgeReceiver : public Application
{
public:
    void Setup(uint16_t port) { m_port = port; }

void PrintResults() {
    int totalNonFire = totalSamples - totalRealFire;

    std::cout << "\n===== FINAL RESULTS =====\n";
    std::cout << "Total Samples:     " << totalSamples << std::endl;
    std::cout << "True Positives:    " << truePositive << std::endl;
    std::cout << "False Positives:   " << falsePositive << std::endl;

    if (totalNonFire > 0) {
        double falseAlarmRate =
            ((double)falsePositive / totalNonFire) * 100.0;

        std::cout << "False Alarm %:     "
                  << falseAlarmRate << " %\n";
    }
}

private:
    virtual void StartApplication() override {
        m_socket = Socket::CreateSocket(GetNode(), UdpSocketFactory::GetTypeId());
        InetSocketAddress local = InetSocketAddress(Ipv4Address::GetAny(), m_port);
        m_socket->Bind(local);
        m_socket->SetRecvCallback(MakeCallback(&EdgeReceiver::HandleRead, this));
    }

    void HandleRead(Ptr<Socket> socket)
    {
        Ptr<Packet> packet;
        Address from;

        while ((packet = socket->RecvFrom(from))) {

            uint8_t buffer[1024];
            packet->CopyData(buffer, packet->GetSize());
            buffer[packet->GetSize()] = '\0';

            std::string payload = std::string((char*)buffer);

            // FORMAT: SENSOR:value:realFire:timestamp
            std::stringstream ss(payload);
            std::string sensor, valueStr, realStr, timeStr;

            std::getline(ss, sensor, ':');
            std::getline(ss, valueStr, ':');
            std::getline(ss, realStr, ':');
            std::getline(ss, timeStr, ':');

            double value = std::stod(valueStr);
            int realFire = std::stoi(realStr);
            double timestamp = std::stod(timeStr);

            if (sensor == "SMOKE") {
                currentCO2 = value;
                smokeReceived = true;
            }
            else if (sensor == "HEAT") {
                previousTemp = currentTemp;
                currentTemp = value;
                heatReceived = true;
            }
            else if (sensor == "FLAME") {
                currentFlame = value;
                flameReceived = true;
            }

            if (smokeReceived && heatReceived && flameReceived) {

                EvaluateFire(realFire, timestamp);

                smokeReceived = false;
                heatReceived = false;
                flameReceived = false;
            }
        }
    }

    void EvaluateFire(int realFire, double timestamp)
    {
        totalSamples++;
        const double CO2_THRESHOLD = 750;
        const double TEMP_DELTA_THRESHOLD = 2.0;

        bool tempTrigger =
            (currentTemp - previousTemp) >= TEMP_DELTA_THRESHOLD;

        bool co2Trigger =
            currentCO2 >= CO2_THRESHOLD;

        bool flameTrigger =
            currentFlame == 1;

        int triggerCount =
            tempTrigger + co2Trigger + flameTrigger;

        bool detectedFire =
            (triggerCount >= 2);

        std::cout << "Time: " << timestamp
                  << " | Smoke: " << currentCO2
                  << " | Flame: " << currentFlame
                  << " | Heat: " << currentTemp
                  << " | Detected: " << detectedFire
                  << " | Real: " << realFire
                  << std::endl;

        if (realFire == 1)
            totalRealFire++;

        if (detectedFire && realFire == 1)
            truePositive++;

        if (detectedFire && realFire == 0)
            falsePositive++;
    }

    Ptr<Socket> m_socket;
    uint16_t m_port;

    double currentTemp = 0;
    double previousTemp = 0;
    double currentCO2 = 0;
    double currentFlame = 0;

    bool smokeReceived = false;
    bool heatReceived = false;
    bool flameReceived = false;

    int totalRealFire = 0;
    int truePositive = 0;
    int falsePositive = 0;
    int totalSamples = 0;
};

NetDeviceContainer CreateLink (Ptr<Node> a, Ptr<Node> b)
{
  PointToPointHelper p2p;
  p2p.SetDeviceAttribute ("DataRate", StringValue ("10Mbps"));
  p2p.SetChannelAttribute ("Delay", StringValue ("5ms"));

  NodeContainer pair (a, b);
  return p2p.Install (pair);
}

void ScheduleSensorData(Ptr<Node> node,
                        Ipv4Address edgeAddress,
                        uint16_t port,
                        std::string sensorName,
                        std::vector<SensorRow> dataset)
{
    Ptr<Socket> sock = Socket::CreateSocket(node, UdpSocketFactory::GetTypeId());
    sock->Connect(InetSocketAddress(edgeAddress, port));

    for (auto &row : dataset)
    {
        double value = 0;

        if (sensorName == "SMOKE")
            value = row.co2;
        else if (sensorName == "HEAT")
            value = row.temperature;
        else if (sensorName == "FLAME")
            value = row.flame;

        Simulator::Schedule(Seconds(row.time), [=]() {
            std::string payload =
                sensorName + ":" +
                std::to_string(value) + ":" +
                std::to_string(row.realFire) + ":" +
                std::to_string(row.time);

            Ptr<Packet> p =
                Create<Packet>((uint8_t*)payload.c_str(), payload.size());

            sock->Send(p);
        });
    }
}

int main (int argc, char *argv[])
{
  Time::SetResolution (Time::NS);

  NodeContainer sensorNodes;
  sensorNodes.Create (3);

  NodeContainer edgeNode;
  edgeNode.Create (1);

  NodeContainer fireDeptNode;
  fireDeptNode.Create (1);

  InternetStackHelper internet;
  internet.Install (sensorNodes);
  internet.Install (edgeNode);
  internet.Install (fireDeptNode);

  NetDeviceContainer s0_edge = CreateLink (sensorNodes.Get (0), edgeNode.Get (0));
  NetDeviceContainer s1_edge = CreateLink (sensorNodes.Get (1), edgeNode.Get (0));
  NetDeviceContainer s2_edge = CreateLink (sensorNodes.Get (2), edgeNode.Get (0));
  NetDeviceContainer edge_fire = CreateLink (edgeNode.Get (0), fireDeptNode.Get (0));

  Ipv4AddressHelper address;

  address.SetBase ("10.1.1.0", "255.255.255.0");
  Ipv4InterfaceContainer i_s0 = address.Assign (s0_edge);

  address.SetBase ("10.1.2.0", "255.255.255.0");
  Ipv4InterfaceContainer i_s1 = address.Assign (s1_edge);

  address.SetBase ("10.1.3.0", "255.255.255.0");
  Ipv4InterfaceContainer i_s2 = address.Assign (s2_edge);

  address.SetBase ("10.1.4.0", "255.255.255.0");
  address.Assign (edge_fire);

  Ipv4GlobalRoutingHelper::PopulateRoutingTables();

  std::vector<SensorRow> dataset = ReadCsv("scratch/fire_dataset.csv");

  uint16_t edgePort = 5000;

  Ptr<EdgeReceiver> edgeApp = CreateObject<EdgeReceiver>();
  edgeApp->Setup(edgePort);
  edgeNode.Get(0)->AddApplication(edgeApp);
  edgeApp->SetStartTime(Seconds(0.0));
  edgeApp->SetStopTime(Seconds(dataset.back().time + 1));

  ScheduleSensorData(sensorNodes.Get(0), i_s0.GetAddress(1), edgePort, "SMOKE", dataset);
  ScheduleSensorData(sensorNodes.Get(1), i_s1.GetAddress(1), edgePort, "HEAT", dataset);
  ScheduleSensorData(sensorNodes.Get(2), i_s2.GetAddress(1), edgePort, "FLAME", dataset);

  Simulator::Schedule(
    Seconds(dataset.back().time + 0.5),
    &EdgeReceiver::PrintResults,
    edgeApp
  );

  Simulator::Stop (Seconds (dataset.back().time + 1));
  Simulator::Run ();
  Simulator::Destroy ();

  return 0;
}