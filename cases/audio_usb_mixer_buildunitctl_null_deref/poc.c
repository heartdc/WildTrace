/* Reproduction driver for audio_usb_mixer AudioUsbBuildMixerUnitCtl null deref.
 *
 * Case: audio_usb_mixer_buildunitctl_null_deref
 * Defect: drivers/hdf_core/framework/model/audio/usb/src/audio_usb_mixer.c
 *   L1647 UsbBuildMixerUnitCtlInitKcontrol(struct AudioKcontrol *kcontrol, ...)
 *   L1649     kcontrol = &g_usbFeatureUnitCtl;      // only the local copy
 *   L1698 UsbBuildMixerUnitCtlInitKcontrol(kcontrol, mixElemInfo);  // kcontrol still NULL
 *   L1699 len = AudioUsbCheckMappedName(map, kcontrol->name, ...);  // NULL deref
 *
 * Same as tools/harness/repro/audio_usb_mixer/harness.c (extracted.inc = L1647-1659
 * and L1661-1714 copied verbatim; see build.sh, compiled with -O0 on purpose).
 */
/* Equivalent ASan harness for audio_usb_mixer.c AudioUsbBuildMixerUnitCtl.
 *
 * Defect (CWE-476): UsbBuildMixerUnitCtlInitKcontrol takes struct AudioKcontrol *
 * by value and does  kcontrol = &g_usbFeatureUnitCtl;  — the caller's
 * AudioKcontrol *kcontrol (initialised to NULL) is never updated. Back in
 * AudioUsbBuildMixerUnitCtl the very next statement dereferences it:
 *     len = AudioUsbCheckMappedName(map, kcontrol->name, KCTL_NAME_LEN);
 * (L1699 in audio_usb_mixer.c). Sibling function AudioUsbFeatureCtlInit does it
 * correctly with a double pointer (L1367) and the caller re-checks
 * kcontrol == NULL (L1495).
 *
 *   ./build.sh            trigger -> SEGV at kcontrol->name (NULL), extracted.inc:54
 *   ./build.sh control    call the init helper directly and print the caller's pointer
 */
#include "shim.h"

static struct AudioKcontrol g_usbFeatureUnitCtl;   /* same file:1286 (static) */

#include "extracted.inc"

int main(int argc, char **argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);

    if (control) {
        /* control: show the by-value helper cannot update the caller's pointer */
        struct UsbMixerElemInfo info;
        memset(&info, 0, sizeof(info));
        struct AudioKcontrol *k = NULL;
        fprintf(stderr, "[run] control: k before = %p\n", (void *)k);
        UsbBuildMixerUnitCtlInitKcontrol(k, &info);
        fprintf(stderr, "[run] control: k after helper = %p (still NULL)\n", (void *)k);
        fprintf(stderr, "[run] control: done\n");
        return 0;
    }

    struct UsbMixerBuild state;
    memset(&state, 0, sizeof(state));
    struct UsbMixerInterface mixer;
    memset(&mixer, 0, sizeof(mixer));
    state.mixer = &mixer;
    struct AudioCard card;
    memset(&card, 0, sizeof(card));
    static struct AudioUsbDriver driver;
    memset(&driver, 0, sizeof(driver));
    driver.audioCard = &card;
    state.audioUsbDriver = &driver;

    struct MixerUnitCtlParam param;
    param.numOuts = 1;
    param.itemChannels = 2;

    struct uac_mixer_unit_descriptor *desc = NULL;

    fprintf(stderr, "[run] AudioUsbBuildMixerUnitCtl numOuts=%d itemChannels=%d\n",
            param.numOuts, param.itemChannels);
    fflush(stderr);
    AudioUsbBuildMixerUnitCtl(&state, desc, &param, /*unitId*/ 1, /*usbAudioTerm*/ NULL);
    fprintf(stderr, "[run] returned\n");
    return 0;
}
