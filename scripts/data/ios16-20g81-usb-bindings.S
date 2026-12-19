// SPDX-License-Identifier: BSD-2-Clause
// Pinned iOS 16.6.1 20G81 IOUSBDeviceFamily bindings. Addresses are the
// actual post-prelink functions/data in the target IOUSBDeviceFamily image.
// The controller vtable address point is 0xfffffff00af110d0; __ZTV points at
// its 16-byte header at 0xfffffff00af110c0.
.macro BIND name, value
.globl \name
.set \name, \value
.endm

BIND __ZTV21IOUSBDeviceController,                         0xfffffff00af110c0
BIND __ZN21IOUSBDeviceController10gMetaClassE,             0xfffffff00bb9aa88
BIND __ZN21IOUSBDeviceControllerC2EPK11OSMetaClass,        0xfffffff009dfc598
BIND __ZN21IOUSBDeviceControllerD2Ev,                      0xfffffff009dfc5b8
BIND __ZN21IOUSBDeviceController4freeEv,                   0xfffffff009dfe2ac
BIND __ZN21IOUSBDeviceController13setPropertiesEP8OSObject, 0xfffffff009e059e4
BIND __ZN21IOUSBDeviceController5startEP9IOService,        0xfffffff009dfd59c
BIND __ZN21IOUSBDeviceController4stopEP9IOService,         0xfffffff009dfe13c
BIND __ZN21IOUSBDeviceController20callPlatformFunctionEPK8OSSymbolbPvS3_S3_S3_, 0xfffffff009dfe320
BIND __ZN21IOUSBDeviceController10createPipeER21tCreatePipeParameters, 0xfffffff009dfe3e8
BIND __ZN21IOUSBDeviceController12activatePipeEP15IOUSBDevicePipe, 0xfffffff009dfe47c
BIND __ZN21IOUSBDeviceController14deactivatePipeEP15IOUSBDevicePipe, 0xfffffff009dfe54c
BIND __ZNK21IOUSBDeviceController10getAddressEv,          0xfffffff009dfe5d0
BIND __ZN21IOUSBDeviceController15createPipeGatedER21tCreatePipeParametersRP15IOUSBDevicePipe, 0xfffffff009dfe438
BIND __ZN21IOUSBDeviceController17activatePipeGatedEP15IOUSBDevicePipe, 0xfffffff009dfe4c4
BIND __ZN21IOUSBDeviceController19deactivatePipeGatedEP15IOUSBDevicePipe, 0xfffffff009dfe594
BIND __ZN21IOUSBDeviceController13nativeSlot176Ev,        0xfffffff009dff804
BIND __ZN21IOUSBDeviceController21handleUserlandCommandEP8OSStringP8OSObject, 0xfffffff009dfc630
BIND __ZN21IOUSBDeviceController13nativeSlot190Ev,        0xfffffff009e00ec4
BIND __ZN21IOUSBDeviceController13nativeSlot191Ev,        0xfffffff009e01074
BIND __ZN21IOUSBDeviceController13nativeSlot194Ej,        0xfffffff009dfe914
BIND __ZN21IOUSBDeviceController16handleUSBSuspendEv,     0xfffffff009e024d8
BIND __ZN21IOUSBDeviceController14handleUSBResetEv,       0xfffffff009e026d4
BIND __ZN21IOUSBDeviceController23handleUSBConnectionDoneEv, 0xfffffff009e0294c
BIND __ZN21IOUSBDeviceController13nativeSlot200Ev,        0xfffffff009dfed58
BIND __ZN21IOUSBDeviceController13nativeSlot201Ev,        0xfffffff009e0848c
BIND __ZN21IOUSBDeviceController21handleUSBCableConnectEv, 0xfffffff009e02a74
BIND __ZN21IOUSBDeviceController24handleUSBCableDisconnectEv, 0xfffffff009e02658
BIND __ZN21IOUSBDeviceController13nativeSlot206Ev,        0xfffffff009e025a4
BIND __ZN21IOUSBDeviceController16getDeviceAddressEv,     0xfffffff009dfeef8
BIND __ZN21IOUSBDeviceController13nativeSlot210Ev,        0xfffffff009dfef00
BIND __ZN21IOUSBDeviceController13nativeSlot211Ev,        0xfffffff009dfef40
BIND __ZN21IOUSBDeviceController13nativeSlot212Ev,        0xfffffff009dfef74
BIND __ZN21IOUSBDeviceController13nativeSlot213Ev,        0xfffffff009dfe944
BIND __ZN21IOUSBDeviceController13nativeSlot214Ev,        0xfffffff009dfeeb8
BIND __ZN21IOUSBDeviceController13nativeSlot215Ev,        0xfffffff009dfeef4
BIND __ZN21IOUSBDeviceController13nativeSlot217Ev,        0xfffffff009e012b0
BIND __ZN21IOUSBDeviceController13nativeSlot218Ev,        0xfffffff009e01528
BIND __ZN21IOUSBDeviceController13nativeSlot219Ev,        0xfffffff009e01428
BIND __ZN21IOUSBDeviceController13nativeSlot220Ev,        0xfffffff009e016b4
BIND __ZN21IOUSBDeviceController13nativeSlot221Ev,        0xfffffff009e01df8
BIND __ZN21IOUSBDeviceController13nativeSlot222Ev,        0xfffffff009e06190
BIND __ZN21IOUSBDeviceController13nativeSlot223Ev,        0xfffffff009dfeff8
BIND __ZN21IOUSBDeviceController13nativeSlot224Ev,        0xfffffff009dfc818
BIND __ZN21IOUSBDeviceController13nativeSlot225Ev,        0xfffffff009dff008
BIND __ZN21IOUSBDeviceController2ioEiP18IOMemoryDescriptoryP21IOUSBDeviceCompletionPyj, 0xfffffff009dff37c
BIND __ZN21IOUSBDeviceController15allocateRequestEv,    0xfffffff009dff5d4
BIND __ZN21IOUSBDeviceController11freeRequestEP24_IOUSBDeviceIORequestTag, 0xfffffff009dff604
BIND __ZN21IOUSBDeviceController13getDMACommandEv,        0xfffffff009dff610
BIND __ZN21IOUSBDeviceController13nativeSlot232Ev,        0xfffffff009e08174
BIND __ZN21IOUSBDeviceController13nativeSlot234EPj,       0xfffffff009dff7f0
BIND __ZN21IOUSBDeviceController12readyForHostEv,        0xfffffff009dfe5d8
BIND __ZN21IOUSBDeviceController18completeEndpointIOEP24_IOUSBDeviceIORequestTag, 0xfffffff009dfe69c

// IOUSBDeviceInterface (20G81 instance 0x130, vtable 0x6e0f678)
BIND __ZN20IOUSBDeviceInterface10gMetaClassE,             0xfffffff00bb9a9c0
BIND __ZNK20IOUSBDeviceInterface24getAlternateSettingCountEv, 0xfffffff009df09a4
BIND __ZN20IOUSBDeviceInterface31getPipeCountForAlternateSettingEh, 0xfffffff009df09f0
BIND __ZN20IOUSBDeviceInterface26getPipeForAlternateSettingEih, 0xfffffff009df0a40
BIND __ZN20IOUSBDeviceInterface20nativeSetDescriptionEPKc, 0xfffffff009df0be4
BIND __ZN20IOUSBDeviceInterface25nativeAddAlternateSettingEiii, 0xfffffff009df0cc8
BIND __ZN20IOUSBDeviceInterface14nativeFinalizeEv,       0xfffffff009df0e10
BIND __ZN20IOUSBDeviceInterface23nativeSetControlHandlerEP8OSObjectPFbS1_PK24IOUSBDeviceFunctionSetupPiPP18IOMemoryDescriptorPyP28IOUSBDeviceControlCompletionE, 0xfffffff009df0fec
BIND __ZN20IOUSBDeviceInterface25nativeClearControlHandlerEP8OSObject, 0xfffffff009df10f4
BIND __ZN20IOUSBDeviceInterface16nativeCreatePipeEiiiiii, 0xfffffff009df2050
BIND __ZN20IOUSBDeviceInterface26nativeSetDescriptorHandlerEPFjPvPhjjjjjS0_ES0_, 0xfffffff009df2cac

// IOUSBDevicePipe (20G81 instance 0x70, vtable 0x6e0fdc0)
BIND __ZN15IOUSBDevicePipe12getDirectionEv,             0xfffffff009df49cc
BIND __ZN15IOUSBDevicePipe8nativeIOEP18IOMemoryDescriptoryP21IOUSBDeviceCompletionPyj, 0xfffffff009df52b0
BIND __ZN15IOUSBDevicePipe16nativeAbortGatedEv,          0xfffffff009df5358

// IOUSBDeviceControlRequest (20G81 instance 0xa0, vtable 0x6e0ff58)
BIND __ZN25IOUSBDeviceControlRequest21withControllerOptionsEP21IOUSBDeviceControlleriij, 0xfffffff009df5f90
BIND __ZN25IOUSBDeviceControlRequest5resetEv,            0xfffffff009df63d0
BIND __ZN25IOUSBDeviceControlRequest18processSetupPacketEv, 0xfffffff009df6fb4
BIND __ZN25IOUSBDeviceControlRequest15inputDataPacketEPhy, 0xfffffff009df74e4

