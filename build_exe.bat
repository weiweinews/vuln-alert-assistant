@echo off
chcp 65001 >nul
cd /d "%~dp0"

echo ============================================
echo  漏洞预警助手 - 单文件 EXE 打包脚本
echo ============================================

echo [1/4] 创建独立虚拟环境（Python 3.11）...
py -3.11 -m venv .venv
if errorlevel 1 (
  echo 未找到 Python 3.11，请先安装：https://www.python.org/downloads/release/python-3119/
  pause
  exit /b 1
)
call .venv\Scripts\activate.bat

echo [2/4] 安装依赖...
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install pyinstaller

echo [3/4] 清理旧构建...
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist

echo [4/4] 打包单文件 exe（不启用 UPX、不加壳、不混淆）...
python -m PyInstaller --noconfirm --clean --onefile --noconsole --noupx ^
  --name "漏洞预警助手" ^
  --exclude-module PyQt6.QtWebEngineCore ^
  --exclude-module PyQt6.QtWebEngineWidgets ^
  --exclude-module PyQt6.QtMultimedia ^
  --exclude-module PyQt6.QtQuick ^
  --exclude-module PyQt6.QtQml ^
  --exclude-module numpy ^
  main.py

if errorlevel 1 (
  echo 打包失败，请检查上方错误信息。
  pause
  exit /b 1
)

echo.
echo 打包完成：dist\漏洞预警助手.exe
echo 可直接双击运行，无需安装 Python 或依赖。
pause
