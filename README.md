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
