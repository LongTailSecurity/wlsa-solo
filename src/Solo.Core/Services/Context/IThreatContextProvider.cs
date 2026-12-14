using Solo.Core.Models;

namespace Solo.Core.Services.Context;

/// <summary>
/// Resolves contextual attributes for a <see cref="Detection"/> — time-of-day
/// classification, user-account category, host role inference. Phase C-2b
/// provides a deterministic implementation; later phases may swap in a
/// data-driven resolver backed by SQLite history.
/// </summary>
public interface IThreatContextProvider
{
    /// <summary>Return the time-of-day bucket for the detection's UTC timestamp.</summary>
    TimeContext ResolveTimeContext(Detection detection);

    /// <summary>Categorise the user name as service / admin / regular / unknown.</summary>
    UserContext ResolveUserContext(Detection detection);

    /// <summary>Infer the host role from the computer name (DC / server / workstation).</summary>
    ComputerContext ResolveComputerContext(Detection detection);
}
