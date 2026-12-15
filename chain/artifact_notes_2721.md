# Artifact acquisition notes — iOS 27.2.1 IPSW

Quest to get the `CVE-2026-132466` FaceTime binary pair (27.2.1 vs 27.3)
without a device. Result: kernelcache is fetchable and plaintext-compressed;
the userspace OS images are AEA-encrypted (WKMS/FCS) and cannot be decrypted
offline. FaceTime lives in the encrypted cryptex.

## The IPSW

- Device used: `iPhone16,1` (iPhone 15 Pro), build `24B156` (27.2.1),
  `24C69` is 27.3. URL from `api.ipsw.me/v4/device/iPhone16,1?type=ipsw`.
- 27.2.1 `*_Restore.ipsw`: 12,571,316,605 bytes. Server supports HTTP range
  requests, so entries can be inspected without downloading the whole file.
- 127 zip entries; zip64 central directory at offset 12,571,305,019.

Largest entries (uncompressed / compressed / method):

```
 9,261,023,232  9,261,023,232  stored   141-08615-226.dmg.aea     <- Cryptex (AppOS/SystemOS)
 2,415,919,104  2,415,919,104  stored   141-09586-233.dmg.aea
   247,463,963    189,798,281  deflate  141-09491-250.dmg         <- RestoreRamDisk
   245,366,811    187,654,923  deflate  141-10399-248.dmg
   243,269,632    243,269,632  stored   141-09537-249.dmg.aea
    22,665,289     22,647,831  deflate  kernelcache.release.iphone16
    16,777,216      8,965,061  deflate  141-08824-252.dmg
       411,736         28,130  deflate  BuildManifest.plist
```

BuildManifest `BuildIdentities` confirms `Cryptex1,AppOS` and
`Cryptex1,SystemOS` map to the `.dmg.aea` entries; RestoreRamDisk is the
plain `141-09491-250.dmg`.

## What is readable

- `BuildManifest.plist` — XML, fetched via range (411,736 bytes).
- `kernelcache.release.iphone16` — fetched via range (22,665,289 bytes).
  - DER-wrapped `IM4P` / `krnl` / `KernelManagement_host-514.40.8`,
    payload starts with the LZFSE (`bvx2`) stream magic, no encryption flag.
  - Kernel-only: no userspace binaries, no FaceTime, no shared cache.
  - Useful only for kernel-CVE diffs (e.g. `CVE-2026-132409`), not for the
    sandbox-escape entry.

## What is not readable

`141-08615-226.dmg.aea` begins:

```
PK..141-08615-226.dmg.aea
AEA1
com.apple.wkms.url           https://wkms.sd.apple.com
com.apple.wkms.auth-data     (b64 blob)
com.apple.wkms.fcs-response  {"enc-request": "...", "wrapped-key": "..."}
com.apple.wkms.fcs-key-url   https://wkms-public.apple.com/fcs-keys/...
```

That is Apple's WKMS/FCS key wrapping: the content key is wrapped and only
unwraps with Apple's service authorization (device-bound). It is not a
password or a public key, and there is no offline key in the IPSW.

The FaceTime Mach-O and `dyld_shared_cache` are inside these cryptex AEA
archives. Same for 27.3.

## What the trigger work needs

A decrypted dump from devices on both builds, dropped into `work/` (git-ignored):

- 27.2.1 and 27.3 `dyld_shared_cache_arm64e` (or the specific FaceTime
  dylib/daemon extracted from it), and
- the FaceTime app/daemon Mach-O from each build's rootfs, e.g.
  `/Applications/FaceTime.app/FaceTime` or the FaceTime component binary
  resolved by `CFBundleIdentifier == com.apple.FaceTime` in the cryptex.

Then: `tools/diff_builds.sh` + Diaphora per `recover_trigger.md`.
