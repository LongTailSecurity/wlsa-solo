using System.Linq;
using FluentAssertions;
using WLSA.Common.Mitre;
using Xunit;

namespace Solo.Core.Tests;

public class MitreCatalogTests
{
    [Fact]
    public void AllMappedTechniquesExistInCatalog()
    {
        var missing = EventIdToTechniques.All
            .SelectMany(kv => kv.Value)
            .Distinct()
            .Where(id => !MitreCatalog.Contains(id))
            .ToArray();

        missing.Should().BeEmpty(
            "every technique referenced from EventIdToTechniques must be registered in MitreCatalog; missing: {0}",
            string.Join(", ", missing));
    }

    [Fact]
    public void EventId4625_MapsToBruteForceAndValidAccounts()
    {
        var techniques = EventIdToTechniques.Lookup(4625);
        techniques.Should().Contain("T1110.001");
        techniques.Should().Contain("T1078");
    }

    [Fact]
    public void Catalog_ExposesAtLeastTwelveTechniques()
    {
        MitreCatalog.All.Count.Should().BeGreaterOrEqualTo(12);
    }
}
