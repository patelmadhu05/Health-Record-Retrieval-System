@echo off
cd /d "d:\Healthcare records retreival system\healthcare records retreival system"
C:\Users\SUHANI\AppData\Local\Python\pythoncore-3.14-64\python.exe run_simulation.py > simulation_final.log 2>&1
echo Simulation complete. Output saved to simulation_final.log
pause
