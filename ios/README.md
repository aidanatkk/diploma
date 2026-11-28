# Sfera на iPhone — экспериментальная поддержка

Общий Python-интерфейс, анкеты, SQLite и HTTPS-клиент используются на обеих платформах.
На iOS `sfera/ios_crypto.py` вызывает `SferaVault.swift` через Pyobjus.
Swift хранит 256-битный AES-ключ в Keychain с `WhenPasscodeSetThisDeviceOnly`
и `userPresence`, выполняет AES-GCM через CryptoKit. Ключ не синхронизируется
через iCloud и не передаётся в Python. **Это не неэкспортируемый AES-ключ Secure Enclave:**
после подтверждения пользователя ключ находится в памяти Swift до блокировки.

Статус: Python-часть проверяется на Linux; Swift, Keychain, системная аутентификация,
сборка Xcode и запуск на iPhone ещё не проверены. Готового IPA нет.
Android по-прежнему собирается своим `buildozer.spec`; iOS использует отдельный путь ниже.

## 1. Подготовить Mac

Нужен **полный Xcode** с iOS SDK, совместимый с установленной macOS,
а не только `/Library/Developer/CommandLineTools`. Откройте Xcode хотя бы один раз,
дождитесь установки компонентов и примите лицензию. Проверьте:

```sh
xcodebuild -version
```

Если Xcode установлен в `/Applications/Xcode.app`, выберите его:

```sh
sudo xcode-select --switch /Applications/Xcode.app/Contents/Developer
```

В корне `sfera-mobile`/`diploma`, в отдельном терминале:

```sh
brew install autoconf automake libtool pkg-config
"$(brew --prefix python@3.12)/bin/python3.12" -m venv .venv-ios
source .venv-ios/bin/activate
python -m pip install --upgrade pip
python -m pip install kivy-ios
python scripts/prepare_ios.py
mkdir -p .ios-build/toolchain
cd .ios-build/toolchain
toolchain build python3 kivy pyobjus openssl
toolchain pip install certifi
toolchain create Sfera ../app
```

Это первый, ещё не проверенный на Mac маршрут сборки. Не меняйте Android-окружение
и не копируйте туда пакеты iOS. При ошибке сохраните полный журнал и версии Xcode,
kivy-ios и recipes; после успешной сборки их необходимо зафиксировать.

## 2. Настроить созданный проект Xcode

Откройте созданный `.xcodeproj` внутри `.ios-build/toolchain`.

1. Добавьте исходный файл `ios/SferaVault.swift` через **Add Files to…**.
   Обязательно отметьте **Target Membership** приложения. Проверьте присутствие
   файла в **Build Phases → Compile Sources**. Не помещайте Swift только в Python-папку:
   это не скомпилирует мост. Bridging Header для этого модуля не нужен.
2. Deployment Target: **iOS 13.0 или выше**, если toolchain требует более новую версию,
   используйте её. Swift Language Version: **Swift 5**.
   В Link Binary With Libraries добавьте `Security.framework`,
   `LocalAuthentication.framework`, `CryptoKit.framework`.
3. В Info / Info.plist добавьте **Privacy - Face ID Usage Description**
   (`NSFaceIDUsageDescription`): `Unlock your encrypted Sfera research vault.`
4. В Signing & Capabilities выберите свою Team, включите Automatically manage signing
   и задайте уникальный Bundle Identifier. Не включайте Keychain Sharing или iCloud:
   приложению достаточно собственного Keychain access group.
5. Выберите подключённый iPhone, подтвердите доверие компьютеру и при необходимости
   включите Developer Mode на устройстве. Нажмите Run.

На телефоне должен быть задан код блокировки. Отсутствие Swift-моста, недоступный ключ
или отказ в аутентификации блокируют открытие хранилища; перехода к настольному паролю нет.
Симулятор подходит для первичной проверки интерфейса, но не заменяет проверку Keychain
и биометрии на физическом устройстве. Установка другим людям требует отдельного
подписанного распространения (например, TestFlight), а не передачи Android APK.

## 3. После изменения Python-кода

Из корня репозитория снова выполните `python scripts/prepare_ios.py`, затем Run в Xcode.
Xcode получает только подготовленные файлы из `.ios-build/app`. Не редактируйте
эту копию напрямую. Тесты, backend, окружения и база с ответами в неё не входят.

## Обязательные испытания до реальных данных

- Первый запуск с кодом блокировки; Face ID/Touch ID и fallback на код; отмена запроса.
- Повторное открытие после закрытия приложения и перезапуска телефона.
- Блокировка через 4 минуты и при уходе в фон; отсутствие повторного открытия
  из запоздалого callback после блокировки; блокировка во время синхронизации.
- Подмена nonce, ciphertext, тега и UUID: запись отклоняется.
- Ключ недоступен/удалён при существующей базе: новый ключ не создаётся.
- Снятие кода устройства, переустановка приложения, backup/restore и потеря ключа.
  Восстановление ключа не реализовано; Keychain может переживать удаление приложения.
- TLS, повторы отправки и подтверждения сервера на физическом iPhone.
- Safe areas, клавиатура, портретная ориентация, переключатель приложений.

Пока нет iOS-защиты предпросмотра в переключателе приложений и политики исключения
файлов базы из backup. Не заявляйте аналог Android FLAG_SECURE: iOS не предоставляет
приложению такую же общую блокировку пользовательских скриншотов. Очистка ссылки
на ключ не гарантирует обнуление всех копий в памяти. Обнаружение удаления/отката
базы остаётся отдельной задачей, общей для обеих платформ.

## Первичные источники

- https://github.com/kivy/kivy-ios
- https://pyobjus.readthedocs.io/en/latest/quickstart.html
- https://developer.apple.com/documentation/security/ksecattraccessiblewhenpasscodesetthisdeviceonly
- https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/userpresence
- https://developer.apple.com/documentation/cryptokit/aes/gcm
