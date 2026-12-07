1. Project Introduction
AppLens is a Linux monitoring tool that shows how much processor, memory, disk and network a single application uses. The user types the name of an application, such as firefox or python3, and the tool finds all its processes, groups them and shows one page with all the details.
2. Objectives
• Show the resource usage of any running application by name.
• Divide processor time into user space and kernel space.
• Show process states, priority, context switches and memory behaviour.
• Show file permissions, open files, disk input-output and network connections.
• Read kernel log events and control processes using signals.
• Display everything on a web dashboard with live charts, alerts and downloadable reports.
3. Technologies Used:
   Linux : Operating system and data source. The kernel publishes live process data in /proc and /sys, and kernel messages through dmesg
   Python 3: Main language. A background thread reads the kernel files every 2 seconds and calculates the rates
   Flask : Python web framework that serves the data as JSON and the dashboard page
   SQLite : Database that stores per-application history for one hour and alert records for one day
   HTML, CSS and JavaScript: The dashboard in the browser, with charts drawn without any chart library
   Bash: Test script that creates repeatable load, and the race condition demo
 4. Features
• Application search: type a full or partial name to get one profile page with all four phases.
• Live dashboard: cards for CPU, memory, swap, disk, network and temperature, with charts, per-core usage and the top five applications.
• CPU split: user-space and kernel-space share of each application.
• Process and memory details: states, nice value, context switches, resident, virtual and shared memory, minor and major page faults.
• File and network details: executable permissions, open files, disk read and write rates, and TCP and UDP connections with listening ports.
• Security checks: flags a deleted or writable executable, a setuid file, and a program running as root, and computes the SHA-256 hash of the running program.
• Kernel events: shows out-of-memory kills, segmentation faults and the loaded modules.
• Control: pause, resume, terminate and change the priority of a process.
• Alerts and reports: warns when CPU, memory or zombie limits are crossed, keeps history, and exports CSV and JSON reports.
• Safe by design: runs only on localhost, checks the host name, requires a special header for actions and escapes all displayed text.
5. Installation and Execution Steps
These steps are for Kali Linux or Ubuntu.
Step 1. Install Python and Flask
sudo apt update
sudo apt install -y python3 python3-pip
pip install flask
If pip reports an externally managed environment, use sudo apt install -y python3-flask instead.
Step 2. Create the project folder and the file
mkdir ~/applens
cd ~/applens
nano app.py
Paste the program code, then press Ctrl+O, Enter and Ctrl+X to save.
Step 3. Allow reading the kernel log (optional, for Phase 4)
sudo sysctl kernel.dmesg_restrict=0
Step 4. Run the program
python3 app.py
SQLite needs no installation. The database file applens.db is created automatically.
Step 5. Open the dashboard
Open a browser and go to http://127.0.0.1:5000
Step 6. Use it
1.  The Dashboard tab shows the whole system.
2.  1.  Type an application name in the search box and press Enter to open its profile.
3.  Use the Pause, Resume, Terminate and Renice buttons in the process table to control it.
4.  Click CSV or JSON at the top to download a report.
 Step 7. Test it with load (optional)
yes > /dev/null &
Search for yes in the dashboard to see mostly kernel-space CPU. Stop it with pkill yes.
Step 8. Stop the program
Press Ctrl+C in the terminal where it is running.
3.  Type an application name in the search box and press Enter to open its profile.
4.  Use the Pause, Resume, Terminate and Renice buttons in the process table to control it.
5.  Click CSV or JSON at the top to download a report.
