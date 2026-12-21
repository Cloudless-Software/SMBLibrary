using System;

namespace Cloudless.SMB.SMB2
{
    [Flags]
    public enum SMB2TransformHeaderFlags : ushort
    {
        Encrypted = 0x0001,
    }
}
