/* --- verbatim from drivers/hdf_core/framework/model/audio/usb/src/audio_usb_mixer.c (1647-1659) --- */
static void UsbBuildMixerUnitCtlInitKcontrol(struct AudioKcontrol *kcontrol, struct UsbMixerElemInfo *mixElemInfo)
{
    kcontrol = &g_usbFeatureUnitCtl;
    kcontrol->name = (char *)OsalMemCalloc(KCTL_NAME_LEN);
    if (kcontrol->name == NULL) {
        AUDIO_DEVICE_LOG_ERR("OsalMemCalloc name is failed");
        OsalMemFree(mixElemInfo->privateData);
        OsalMemFree(mixElemInfo);
        return;
    }
    kcontrol->privateValue = (unsigned long)(uintptr_t)(void *)mixElemInfo;
    DListHeadInit(&kcontrol->list);
}
/* --- verbatim from drivers/hdf_core/framework/model/audio/usb/src/audio_usb_mixer.c (1661-1714) --- */
static void AudioUsbBuildMixerUnitCtl(struct UsbMixerBuild *state, struct uac_mixer_unit_descriptor *desc,
    struct MixerUnitCtlParam *mixCtlParam, int32_t unitId, struct UsbAudioTerm *usbAudioTerm)
{
    struct UsbMixerElemInfo *mixElemInfo = NULL;
    uint32_t i;
    struct AudioKcontrol *kcontrol = NULL;
    uint8_t *controls = NULL;
    int32_t len;
    const struct UsbMixerNameMap *map = NULL;
    struct AudioCard *audioCard = NULL;

    map = AudioUsbFindMap(state->map, unitId, 0);
    if (!(map == NULL || map->name != NULL || map->dB != NULL)) {
        AUDIO_DRIVER_LOG_ERR("param is null");
        return;
    }

    mixElemInfo = OsalMemCalloc(sizeof(*mixElemInfo));
    if (mixElemInfo == NULL) {
        AUDIO_DEVICE_LOG_ERR("OsalMemCalloc failed");
        return;
    }
    AudioUsbMixerElemInitStd(&mixElemInfo->head, state->mixer, unitId);
    mixElemInfo->control = mixCtlParam->itemChannels + 1; /* based on 1 */
    mixElemInfo->valType = USB_MIXER_S16;
    for (i = 0; i < mixCtlParam->numOuts; i++) {
        controls = uac_mixer_unit_bmControls(desc, state->mixer->protocol);
        if (controls != NULL &&
            AudioUsbCheckMatrixBitmap(controls, mixCtlParam->itemChannels, i, mixCtlParam->numOuts)) {
            mixElemInfo->cmask |= (1 << i);
            mixElemInfo->channels++;
        }
    }

    /* get min/max values */
    AudioUsbCtlGetMinMaxVal(mixElemInfo, 0, NULL);

    UsbBuildMixerUnitCtlInitKcontrol(kcontrol, mixElemInfo);
    len = AudioUsbCheckMappedName(map, kcontrol->name, KCTL_NAME_LEN);
    if (len == 0 && AudioUsbGetTermName(state->audioUsbDriver, usbAudioTerm, kcontrol->name, KCTL_NAME_LEN, 0) == 0) {
        (void)sprintf_s(kcontrol->name, KCTL_NAME_LEN, "Mixer Source %d", mixCtlParam->itemChannels + 1);
    }

    AudioUsbAppendCtlName(kcontrol, " Volume", KCTL_NAME_LEN);
    audioCard = state->audioUsbDriver->audioCard;

    if (AudioAddControl(audioCard, kcontrol) == NULL) {
        OsalMemFree(mixElemInfo->privateData);
        OsalMemFree(mixElemInfo);
        OsalMemFree(kcontrol->name);
        return;
    }
    DListInsertHead(&kcontrol->list, &audioCard->controls);
}
