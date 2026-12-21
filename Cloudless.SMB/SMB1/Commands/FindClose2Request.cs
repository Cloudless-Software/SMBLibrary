using System.Text;
using Cloudless.SMB.Utilities;

namespace Cloudless.SMB.SMB1;

/// <summary>
/// SMB_COM_FIND_CLOSE2 Request
/// </summary>
public class FindClose2Request : SMB1Command
{
    public const int ParameterCount = 2;
    // Parameters:
    public ushort SearchHandle;

    public FindClose2Request() : base()
    {
    }

    public FindClose2Request(byte[] buffer, int offset) : base(buffer, offset, false)
    {
        SearchHandle = LittleEndianConverter.ToUInt16(this.SMBParameters, 0);
    }

    public override byte[] GetBytes(bool isUnicode)
    {
        this.SMBParameters = new byte[ParameterCount];
        LittleEndianWriter.WriteUInt16(this.SMBParameters, 0, SearchHandle);
        return base.GetBytes(isUnicode);
    }

    public override CommandName CommandName
    {
        get
        {
            return CommandName.SMB_COM_FIND_CLOSE2;
        }
    }
}
