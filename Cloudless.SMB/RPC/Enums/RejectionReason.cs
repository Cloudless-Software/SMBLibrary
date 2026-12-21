
namespace Cloudless.SMB.RPC
{
    public enum RejectionReason : ushort
    {
        NotSpecified,
        AbstractSyntaxNotSupported,
        ProposedTransferSyntaxesNotSupported,
        LocalLimitExceeded,
    }
}
