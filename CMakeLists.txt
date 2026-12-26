cmake_minimum_required(VERSION 3.21)
project(PVault VERSION 0.1.3 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

option(PVAULT_BUILD_TESTS "Compilar os testes automáticos" ON)

find_package(Qt6 6.7 REQUIRED COMPONENTS Core Gui Qml Quick QuickControls2 DBus Network)
find_package(PkgConfig REQUIRED)
find_package(ZXing 2.2 REQUIRED)
find_package(LibArchive REQUIRED)
find_library(ZXCVBN_LIBRARY zxcvbn REQUIRED)
pkg_check_modules(CRYPTO REQUIRED IMPORTED_TARGET libcrypto>=3.0 libsodium>=1.0.18 libargon2 zlib)
include(GNUInstallDirs)
qt_standard_project_setup(REQUIRES 6.7)
if(QT_KNOWN_POLICY_QTP0004)
    qt_policy(SET QTP0004 OLD) # um só qmldir para o módulo inteiro
endif()

add_compile_options(-Wall -Wextra -Wformat -Wformat-security)

# ---------- Núcleo: criptografia, KDBX, 2FA, importação e exportação (sem interface) ----------
add_library(pvaultcore STATIC
    src/core/error.h src/core/bytes.h src/core/record.h
    src/core/crypto/secret.h src/core/crypto/secret.cpp
    src/core/crypto/crypto.h src/core/crypto/crypto.cpp
    src/core/safefile.h src/core/safefile.cpp
    src/core/gzip.h src/core/gzip.cpp
    src/core/kdbx/xmlnode.h src/core/kdbx/xmlnode.cpp
    src/core/kdbx/kdbx.h src/core/kdbx/kdbx.cpp
    src/core/vault.h src/core/vault.cpp
    src/core/vaultfile.h src/core/vaultfile.cpp
    src/core/generator.h src/core/generator.cpp
    src/core/otp/otp.h src/core/otp/otp.cpp
    src/core/otp/qrcode.h src/core/otp/qrcode.cpp
    src/core/transfer/csv.h src/core/transfer/csv.cpp
    src/core/transfer/transfer.h src/core/transfer/transfer.cpp src/core/transfer/common.h
    src/core/transfer/readpasswords.cpp src/core/transfer/readauthenticators.cpp src/core/transfer/write.cpp
)
target_include_directories(pvaultcore PUBLIC src)
target_link_libraries(pvaultcore PUBLIC Qt6::Core Qt6::Gui PRIVATE PkgConfig::CRYPTO ZXing::ZXing LibArchive::LibArchive ${ZXCVBN_LIBRARY})

# ---------- Aplicativo ----------
# Separado do main() para que os testes usem as mesmas classes
qt_add_library(pvaultapp STATIC)
qt_add_qml_module(pvaultapp
    URI PVault
    VERSION 1.0
    OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/PVault"
    DEPENDENCIES QtQuick
    SOURCES
        src/app/settings.h src/app/settings.cpp
        src/app/session.h src/app/session.cpp
        src/app/models.h src/app/models.cpp
        src/app/importer.h src/app/importer.cpp
        src/app/application.h src/app/application.cpp
        src/app/autolock.h src/app/autolock.cpp
        src/app/hardening.h src/app/hardening.cpp
    src/app/clipboard.h src/app/clipboard.cpp
        src/app/singleinstance.h src/app/singleinstance.cpp
        src/app/glyphprovider.h src/app/glyphprovider.cpp
        src/app/qrprovider.h src/app/qrprovider.cpp
    QML_FILES
        qml/Main.qml qml/SettingsWindow.qml
        qml/pages/UnlockPage.qml qml/pages/EntriesPage.qml qml/pages/EntryDetails.qml qml/pages/CodesPage.qml
        qml/dialogs/EntryDialog.qml qml/dialogs/OtpDialog.qml qml/dialogs/GeneratorDialog.qml qml/dialogs/ImportDialog.qml
        qml/dialogs/ExportDialog.qml qml/dialogs/QrDialog.qml qml/dialogs/PasswordDialog.qml qml/dialogs/RestoreDialog.qml qml/dialogs/ListDialog.qml qml/dialogs/ErrorDialog.qml
        qml/controls/Glyph.qml qml/controls/IconButton.qml qml/controls/ActionButton.qml qml/controls/SecretField.qml
        qml/controls/NotesArea.qml qml/controls/CountdownRing.qml qml/controls/StrengthBar.qml qml/controls/FieldRow.qml
        qml/controls/DialogTitle.qml qml/controls/DialogText.qml qml/controls/PageScroll.qml
        qml/controls/SettingRow.qml qml/controls/SettingSwitch.qml qml/controls/OptionSelector.qml
)
qt_add_resources(pvaultapp icons PREFIX "/pvault/icons" BASE "${CMAKE_CURRENT_SOURCE_DIR}/assets/icons" FILES assets/icons/pvault.svg)
target_include_directories(pvaultapp PUBLIC src src/app)
target_compile_definitions(pvaultapp PUBLIC PVAULT_VERSION="${PROJECT_VERSION}")
target_link_libraries(pvaultapp PUBLIC pvaultcore Qt6::Core Qt6::Gui Qt6::Qml Qt6::Quick Qt6::QuickControls2 Qt6::DBus Qt6::Network)

qt_add_executable(pvault src/main.cpp)
target_link_libraries(pvault PRIVATE pvaultapp pvaultappplugin)

# A aparência vem do módulo QML Perspicio.UI (pacote qml6-module-perspicio-ui), instalado no
# sistema como biblioteca compartilhada. O PVault não leva cópia dela.

# ---------- Instalação ----------
install(TARGETS pvault RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES data/pvault.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES data/org.perspicioos.pvault.metainfo.xml DESTINATION ${CMAKE_INSTALL_DATADIR}/metainfo)
install(FILES docs/pvault.1 DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)
install(FILES assets/icons/pvault.svg DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
foreach(size 16 22 24 32 48 64 128 256)
    install(FILES assets/icons/pvault-${size}.png DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/${size}x${size}/apps RENAME pvault.png)
endforeach()

if(PVAULT_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
