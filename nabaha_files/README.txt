Instructions to run any of the project's simulations.

Requirements:
- OS: Ubuntu 24.04.3 LTS (64-bit)
- ns3: version 3.43
- Python: version 3.12.3

Steps (do the commands one at a time):
1- Update system:
sudo apt update && sudo apt upgrade -y

2- Install build dependencies:
sudo apt install -y build-essential cmake python3 python3-dev python3-pip git libsqlite3-dev libxml2-dev ninja-build pkg-config

3- Download ns-3 v3.43:
mkdir -p ~/ns-3 && cd ~/ns-3
wget https://www.nsnam.org/releases/ns-allinone-3.43.tar.bz2
tar xjf ns-allinone-3.43.tar.bz2

4- Build ns-3 (takes a long time the first time):
cd ~/ns-3/ns-allinone-3.43/ns-3.43
./ns3 configure --enable-examples --enable-tests
./ns3 build

5- Place the simulation folder inside the following path:
/ns-3/ns-allinone-3.43/ns-3.43/scratch

6- (this step is for the final simulation only !!) open the simulation file and find this line near the top of main():
g_logfile.open("/home/ahmad/ns-3/...
Replace "ahmad" with your Ubuntu username. To find it run: whoami

7- Build the simulation:
cd ~/ns-3/ns-allinone-3.43/ns-3.43
./ns3 build

8- Run the simulation (for the final simulation only !!):
Terminal 1:
cd ~/ns-3/ns-allinone-3.43/ns-3.43/scratch/nabaha_final_simulation
python3 middleware.py

Terminal 2:
cd ~/ns-3/ns-allinone-3.43/ns-3.43
./ns3 run scratch/nabaha_final_simulation/fire-simulation.cc

9- Run any other simulation (one terminal):
cd ~/ns-3/ns-allinone-3.43/ns-3.43
./ns3 run scratch/(simulation folder name)/(simulation file name.cc)
