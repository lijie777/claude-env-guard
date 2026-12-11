using System.Threading;
using System.Threading.Tasks;
using ClaudeEnvGuard.Core.Models;

namespace ClaudeEnvGuard.Core.Checks
{
    public interface IEnvCheck
    {
        string Id { get; }
        string Title { get; }
        CheckCategory Category { get; }
        Task<CheckItemResult> RunAsync(EnvContext context, CancellationToken cancellationToken);
    }
}
