using System;

namespace Cloudless.SMB.DFS
{
    [Flags]
    public enum RequestGetDfsReferralExFlags : ushort
    {
        SiteName = 0x0001,
    }
}
