[app]
title = Sfera
package.name = sfera
package.domain = org.sfera
source.dir = .
source.include_exts = py,kv,png,json
source.exclude_dirs = tests,android,ios,scripts,bin,.venv,.venv-android,.venv-ios,.ios-build,.git,__pycache__,.pytest_cache
source.exclude_patterns = sfera/server.py
version = 0.4.0
requirements = python3,kivy==2.3.1,pyjnius,sqlite3,openssl,certifi
orientation = portrait
fullscreen = 0
icon.filename = appdata/icon.png
android.permissions = INTERNET
android.api = 35
android.minapi = 26
android.archs = arm64-v8a
android.allow_backup = False
android.add_src = android/src
android.debug_artifact = apk
p4a.bootstrap = sdl2
p4a.branch = master

[buildozer]
log_level = 2
warn_on_root = 1
