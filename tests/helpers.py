#
#
#

from contextlib import contextmanager
from unittest.mock import patch

from octodns.record import Record

# octodns config for each way a record can be unmanaged by the provider with id
# `test`
UNMANAGED = ({'ignored': True}, {'excluded': ['test']}, {'included': ['other']})

_FLAG = 'octodns_ns1._HAS_MANAGED_BY'


# Record.managed_by arrived after octoDNS 1.23.0, this stands in for it on
# older versions. It and the context managers below can be removed once
# octodns>1.23.0 is the minimum required version.
def _managed_by(record, target_id):
    if record.ignored or target_id in record.excluded:
        return False
    return not record.included or target_id in record.included


@contextmanager
def with_managed_by():
    # with the real method the flag is left alone, so that the detection done
    # at import time is what's tested
    if hasattr(Record, 'managed_by'):
        yield
    else:
        with (
            patch(_FLAG, True),
            patch.object(Record, 'managed_by', _managed_by, create=True),
        ):
            yield


@contextmanager
def without_managed_by():
    with patch(_FLAG, False):
        yield
