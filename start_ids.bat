@echo off
cd /d "D:\hackathon project 2"


set SECRET_KEY=cyberdroidx2026secure
set EMAIL_ADDRESS=cyberdroidx06@gmail.com
set EMAIL_APP_PASSWORD=bxtnyxwnyrkorusj
set TO_EMAIL=cyberdroidx06@gmail.com
set SURICATA_LOG_PATH=D:\hackathon project 2\suricata.log
set ABUSEIPDB_API_KEY=b81d126bb6a2243efb98f574a629eb042e27938ebc2f6317f4eba3ae40d86a43d9a1f2e2de67bdab


start cmd /k ""C:\Program Files\Suricata\suricata.exe" -c "C:\Program Files\Suricata\suricata.yaml" -i "\Device\NPF_{325D86A6-3633-4029-93DA-F8E3EA306593}" -l ."

start cmd /k "python app.py"