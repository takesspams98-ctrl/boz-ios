Make boz work on iOS 12+ (tested up to iOS 27) + online MP server

**Requirements**:
- macOS
- Xcode
- Python 3.10+
- ipsw (`brew install --formula blacktop/tap/ipsw`)

**Input**: boz-v1.3.5.ipa (required sha256: `b7eba04a7ccf957a7530e65164b33f6cb7151827160de37ff11b775f6cef332d`)

**Run**:

```sh
bash build-fixed-ipa.sh boz-v1.3.5.ipa
```

**Output**: boz-v1.3.5-mp.ipa

The rebuilt app opts into native modern iPhone screen sizes. The game world and
Marmalade's IwUI root both use the full physical display, so screen-space effects
also render edge-to-edge. Safe-area insets are intentionally not applied, which
means HUD elements and touch controls may overlap display cutouts or rounded edges.

The main BOZ executable is marked as linked against the iOS 13 SDK while keeping
iOS 12 as its minimum OS version. iOS 13-linked apps are presented at the native
full-screen resolution of later iPhone screen sizes instead of legacy letterboxed
compatibility dimensions.
