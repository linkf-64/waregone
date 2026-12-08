# PyInstaller spec for the Waregone desktop app (Linux and Windows).
#   pyinstaller --noconfirm packaging/waregone.spec
# Run scripts/build-app.sh (Linux) or scripts/build-app.ps1 (Windows): they make the icons first.
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(SPECPATH).parent
ICONS = ROOT / "packaging" / "build-icons"
WIN = sys.platform == "win32"

hidden = collect_submodules("waregone")          # plug-in commands are found with pkgutil
for opt in ("yara", "pefile", "elftools", "oletools", "watchdog", "psutil", "bcc"):
    try:
        __import__(opt)
        hidden += collect_submodules(opt) if opt in ("elftools", "oletools", "watchdog") else [opt]
    except Exception:
        pass

datas = collect_data_files("waregone", includes=["signatures/*.txt", "signatures/rules/*.yar"])
datas += [(str(ROOT / "scripts" / "windows-selftest.ps1"), "scripts")]

# Qt parts that Waregone does not use: makes the app much smaller.
excludes = ["tkinter", "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtWebEngineQuick",
            "PySide6.Qt3DCore", "PySide6.Qt3DRender", "PySide6.QtQuick", "PySide6.QtQml",
            "PySide6.QtQuick3D", "PySide6.QtMultimedia", "PySide6.QtCharts", "PySide6.QtDataVisualization",
            "PySide6.QtPdf", "PySide6.QtLocation", "PySide6.QtBluetooth", "PySide6.QtSensors",
            "PySide6.QtSerialPort", "PySide6.QtDesigner", "PySide6.QtSql", "PySide6.QtTest"]

icon = None
if WIN and (ICONS / "waregone.ico").exists():
    icon = str(ICONS / "waregone.ico")
elif (ICONS / "waregone.png").exists():
    icon = str(ICONS / "waregone.png")

a = Analysis([str(ROOT / "waregone" / "app_main.py")], pathex=[str(ROOT)], datas=datas,
             hiddenimports=hidden, excludes=excludes, noarchive=False)
# Qt plug-ins that pull in QML/Quick, Qt PDF or a copy of GTK, and their libraries.
DROP = ("libqtvirtualkeyboardplugin", "libqpdf", "libqgtk3", "libQt6Quick", "libQt6Qml", "libQt6Pdf",
        "libQt6VirtualKeyboard", "libgtk-3", "libgdk-3", "Qt6Quick", "Qt6Qml", "Qt6Pdf",
        "qtvirtualkeyboardplugin", "qpdf.dll")
a.binaries = [b for b in a.binaries if not any(d in Path(b[0]).name for d in DROP)]
a.datas = [d for d in a.datas if "/translations/" not in d[0].replace("\\", "/")]
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="waregone", icon=icon,
          console=not WIN,          # Windows: no console window behind the app
          uac_admin=False)          # the app asks for Administrator only when you click the button
coll = COLLECT(exe, a.binaries, a.datas, name="waregone")
