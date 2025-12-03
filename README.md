## What's happening here

this driver finds where Windows keeps the SMBIOS data in physical memory and changes it. Randomizes all those identifying strings to make your system look different to anything reading hardware IDs.

I was curious about how complicated this was, and turns out it's not as complicated as you'd think. Windows has these two variables stored away in ntoskrnl.exe - `WmipSMBiosTablePhysicalAddress` and `WmipSMBiosTableLength`. They're not exported or anything, so you have to find them with pattern scanning.

![WmipFindSMBiosStructure Function](images/WmipFindSMBiosStructure.png)

This is the function where those variables live

## The process

Once you find those addresses, you map the physical memory into something you can actually work with. The SMBIOS spec is just a series of typed structures followed by null-terminated strings. Each structure tells you what kind of hardware info it contains (BIOS, motherboard, chassis, whatever).

I loop through all of them and randomize the strings I care about:
- BIOS vendor, version, dates
- System manufacturer, product names, serials
- Motherboard details
- Chassis info

The `randomizeString()` function keeps the same length so nothing breaks, just swaps in random characters.

## Running it

Load the driver and it does its thing automatically on initialization. Check DebugView or a kernel debugger to see what got modified.

---

*Just a small exploration into how Windows handles hardware identification. Hope you find it interesting!*