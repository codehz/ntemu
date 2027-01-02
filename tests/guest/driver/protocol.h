#pragma once

#define DEVICE_NAME L"\\Device\\NtemuTest"
#define SECOND_DEVICE_NAME L"\\Device\\NtemuPeer"
#define DOS_ALIAS L"NtemuFiles"
#define SECOND_DOS_ALIAS L"NtemuPeerFiles"
#define DELETED_ALIAS L"NtemuRemoved"
#define CHILD_NAME L"\\Child"
// FILE_DEVICE_UNKNOWN, function 0x800, METHOD_BUFFERED, read and write access.
#define IOCTL_TRANSFORM 0x22e000u
#define IOCTL_FAIL_HOST 0x22e004u
#define IOCTL_ALIAS_ADD 0x22e008u
#define IOCTL_ALIAS_REMOVE 0x22e00cu
#define IOCTL_REGISTRY_PATH 0x22e010u
#define DYNAMIC_ALIAS L"NtemuLive"
