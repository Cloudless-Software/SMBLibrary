using System;

namespace Cloudless.SMB
{
    [Flags]
    public enum ExtendedAttributeFlags : byte
    {
        FILE_NEED_EA = 0x80,
    }
}
