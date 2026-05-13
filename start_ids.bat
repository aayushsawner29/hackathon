@echo off
cd /d "D:\hackathon project 2"

start cmd /k ""C:\Program Files\Suricata\suricata.exe" -c "C:\Program Files\Suricata\suricata.yaml" -i "\Device\NPF_{325D86A6-3633-4029-93DA-F8E3EA306593}" -l ."

start cmd /k "python app.py"