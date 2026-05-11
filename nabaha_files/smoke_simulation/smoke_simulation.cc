#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/applications-module.h"
#include "ns3/point-to-point-module.h"
#include <fstream>
#include <sstream>
#include <vector>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE ("SmokeOnlyFireSimulation");

struct SensorRow {
    double time;
    double co2;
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
        row.co2 = std::stod(value);

        std::getline(ss, value, ',');
        row.realFire = std::stoi(value);

        data.push_back(row);
    }

    return data;
}

class SmokeReceiver : public Application
{
public:
    void Setup(uint16_t port) { m_port = port; }

    void PrintResults()
    {
        int totalNonFire = totalSamples - totalRealFire;

        std::cout << "\n===== FINAL RESULTS (SMOKE ONLY) =====\n";
        std::cout << "Total Samples:     " << totalSamples << std::endl;
        std::cout << "Total Real Fires:  " << totalRealFire << std::endl;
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
        m_socket->SetRecvCallback(MakeCallback(&SmokeReceiver::HandleRead, this));
    }

    void HandleRead(Ptr<Socket> socket)
    {
        Ptr<Packet> packet;
        Address from;

        while ((packet = socket->RecvFrom(from))) {

            std::vector<uint8_t> buffer(packet->GetSize() + 1);
            packet->CopyData(buffer.data(), packet->GetSize());
            buffer[packet->GetSize()] = '\0';

            std::string payload((char*)buffer.data());

            // FORMAT: co2:realFire:timestamp
            std::stringstream ss(payload);
            std::string co2Str, realStr, timeStr;

            std::getline(ss, co2Str, ':');
            std::getline(ss, realStr, ':');
            std::getline(ss, timeStr, ':');

            double co2 = std::stod(co2Str);
            int realFire = std::stoi(realStr);
            double timestamp = std::stod(timeStr);

            EvaluateFire(co2, realFire, timestamp);
        }
    }

    void EvaluateFire(double co2, int realFire, double timestamp)
    {
        totalSamples++;

        const double CO2_THRESHOLD = 750;

        bool detectedFire = (co2 >= CO2_THRESHOLD);

        std::cout << "Time: " << timestamp
                  << " | Smoke: " << co2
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

    int totalSamples = 0;
    int totalRealFire = 0;
    int truePositive = 0;
    int falsePositive = 0;
};

NetDeviceContainer CreateLink (Ptr<Node> a, Ptr<Node> b)
{
  PointToPointHelper p2p;
  p2p.SetDeviceAttribute ("DataRate", StringValue ("10Mbps"));
  p2p.SetChannelAttribute ("Delay", StringValue ("5ms"));

  NodeContainer pair (a, b);
  return p2p.Install (pair);
}

void ScheduleSmokeData(Ptr<Node> node,
                       Ipv4Address edgeAddress,
                       uint16_t port,
                       std::vector<SensorRow> dataset)
{
    Ptr<Socket> sock = Socket::CreateSocket(node, UdpSocketFactory::GetTypeId());
    sock->Connect(InetSocketAddress(edgeAddress, port));

    for (auto &row : dataset)
    {
        Simulator::Schedule(Seconds(row.time), [=]() {
            std::string payload =
                std::to_string(row.co2) + ":" +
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

  NodeContainer sensorNode;
  sensorNode.Create (1);

  NodeContainer edgeNode;
  edgeNode.Create (1);

  InternetStackHelper internet;
  internet.Install (sensorNode);
  internet.Install (edgeNode);

  NetDeviceContainer link = CreateLink (sensorNode.Get (0), edgeNode.Get (0));

  Ipv4AddressHelper address;
  address.SetBase ("10.1.1.0", "255.255.255.0");
  Ipv4InterfaceContainer interfaces = address.Assign (link);

  Ipv4GlobalRoutingHelper::PopulateRoutingTables();

  std::vector<SensorRow> dataset =
      ReadCsv("scratch/smoke_dataset.csv");

  if (dataset.empty()) {
      std::cerr << "ERROR: Dataset is empty or not found!\n";
      return 1;
  }

  uint16_t port = 5000;

  Ptr<SmokeReceiver> app = CreateObject<SmokeReceiver>();
  app->Setup(port);
  edgeNode.Get(0)->AddApplication(app);
  app->SetStartTime(Seconds(0.0));
  app->SetStopTime(Seconds(dataset.back().time + 1));

  ScheduleSmokeData(sensorNode.Get(0),
                    interfaces.GetAddress(1),
                    port,
                    dataset);

  Simulator::Schedule(
      Seconds(dataset.back().time + 0.5),
      &SmokeReceiver::PrintResults,
      app
  );

  Simulator::Stop (Seconds (dataset.back().time + 1));
  Simulator::Run ();
  Simulator::Destroy ();

  return 0;
}