import sys
from typing import Dict, List, Tuple

if sys.version_info >= (3, 8):
    from typing import TypedDict
else:
    from typing_extensions import TypedDict


TpmsAttestType = TypedDict(
    "TpmsAttestType",
    {
        "extraData": bytes,
        "clockInfo": Dict[str, int],
        "attested.quote.pcrSelect": List[Tuple[int, int]],
        "attested.quote.pcrDigest": bytes,
    },
)
