# Urology Clinic — Android project

This source archive is prepared for Android Gradle Plugin 8.7.3, Gradle 8.9, JDK 17, and Android SDK 35. The included GitHub Actions workflow creates the Android project structure and builds a debug APK. The ZIP itself does not contain a prebuilt APK or Gradle wrapper.

## Local Wi-Fi synchronization

- On Reception, save the Doctor IP and 16-digit pairing code once. Pending patients are then sent automatically (on save, and retried while the app is on screen).
- The Doctor app shows incoming patients immediately. It must be on screen and unlocked once; it keeps receiving after the idle PIN lock, but not when the app is in the background or the screen is off.
- Sync is one-way (Reception to Doctor) and encrypted with AES-GCM. A DHCP address change requires saving the new IP.
- Switching roles requires the device PIN.

## Backup

Doctor only. Encrypted with a password of at least 20 characters; the file is saved and restored through the Android file picker (choose Google Drive) after manual approval.

## Storage (2.0)

SQLite with one AES-GCM encrypted row per patient and encrypted image files. The old `records.enc` is migrated on first launch and kept as `records.enc.bak`. Deleted patients go to a trash. Not yet tested on a device: verify with dummy data first.
