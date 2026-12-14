# Welcome!

## MacOS / Linux Distribution
```bash
curl -fsSL https://raw.githubusercontent.com/galih-didat/coinx-agent-bvg/main/agent.sh | sudo bash
```

## Windows
```bash
curl.exe -fsSL https://raw.githubusercontent.com/galih-didat/coinx-agent-bvg/main/agent.ps1 -o $env:TEMP\agent.ps1; powershell -ExecutionPolicy Bypass -File $env:TEMP\agent.ps1
```

## Windows Update Policy
```bash
curl.exe -fsSL https://raw.githubusercontent.com/galih-didat/coinx-agent-bvg/main/win11-update-policy.ps1 -o $env:TEMP\win11-update-policy.ps1; powershell -ExecutionPolicy Bypass -File $env:TEMP\win11-update-policy.ps1
```

## MacOS Skrip Homebrew as User

### Jalankan dengan Privilege Admin User, tanpa sudo
```bash
bash <(curl -fsSL https://raw.githubusercontent.com/galih-didat/coinx-agent-bvg/main/setup-homebrew-pengguna.sh) <pengguna-admin> <pengguna-user>
```
### Jalankan dengan Privilege User, tanpa sudo
```bash
bash <(curl -fsSL https://raw.githubusercontent.com/galih-didat/coinx-agent-bvg/main/setup-homebrew-pengguna.sh) cek

brew doctor

brew install winget
```
