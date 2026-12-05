using System.Management.Automation.Language;
using Broker.Registry;
using Xunit;

namespace Broker.Tests;

/// <summary>
/// The manifest and the JEA wrapper modules are two independent declarations of every tool's
/// parameter set. The broker validates and forwards only manifest parameters, and the
/// generated .psrc exposes only those parameters, so a wrapper parameter the manifest omits
/// can never be supplied. If that parameter is Mandatory, every call fails inside the JEA
/// session as jea-execution-error, and for a write-tier tool only after a human approved it.
/// set-wsus-update-approval shipped in exactly that state (wrapper required TargetGroup, the
/// manifest did not declare it). These tests compare the two declarations for every tool.
/// </summary>
public sealed class ManifestWrapperParityTests
{
    private static readonly string RepoRoot = ListDirectoryContentsTests.GetRepoRoot();

    private static List<ToolManifest> LoadTools() =>
        System.Text.Json.JsonSerializer.Deserialize<ManifestFile>(
            File.ReadAllText(Path.Combine(RepoRoot, "policy", "manifest.json")))!.Tools;

    public static IEnumerable<object[]> ManifestTools() =>
        LoadTools().Select(t => new object[] { t.ToolId });

    private static ToolManifest LoadTool(string toolId) => LoadTools().Single(t => t.ToolId == toolId);

    private static IReadOnlyList<(string Name, bool Mandatory)> WrapperParameters(ToolManifest tool)
    {
        var modulePath = Path.Combine(RepoRoot, "jea", "modules", tool.JeaMapping.ModuleName + ".psm1");
        Assert.True(File.Exists(modulePath), $"{tool.ToolId}: wrapper module not found at {modulePath}");

        var ast = Parser.ParseFile(modulePath, out _, out var errors);
        Assert.True(errors.Length == 0,
            $"{tool.ToolId}: wrapper module has parse errors: {string.Join("; ", errors.Select(e => e.Message))}");

        var function = ast.FindAll(
                a => a is FunctionDefinitionAst f &&
                     string.Equals(f.Name, tool.JeaMapping.Cmdlet, StringComparison.OrdinalIgnoreCase),
                searchNestedScriptBlocks: true)
            .Cast<FunctionDefinitionAst>()
            .SingleOrDefault();
        Assert.True(function is not null,
            $"{tool.ToolId}: function {tool.JeaMapping.Cmdlet} not found in {tool.JeaMapping.ModuleName}.psm1");

        var parameters = function!.Body.ParamBlock?.Parameters ?? (IEnumerable<ParameterAst>)Array.Empty<ParameterAst>();
        return parameters.Select(p => (p.Name.VariablePath.UserPath, IsMandatory(p))).ToList();
    }

    // Matches [Parameter(Mandatory)] and [Parameter(Mandatory = $true)].
    private static bool IsMandatory(ParameterAst parameter) =>
        parameter.Attributes
            .OfType<AttributeAst>()
            .Where(a => string.Equals(a.TypeName.Name, "Parameter", StringComparison.OrdinalIgnoreCase))
            .SelectMany(a => a.NamedArguments)
            .Any(n => string.Equals(n.ArgumentName, "Mandatory", StringComparison.OrdinalIgnoreCase) &&
                      (n.ExpressionOmitted ||
                       (n.Argument is VariableExpressionAst v &&
                        string.Equals(v.VariablePath.UserPath, "true", StringComparison.OrdinalIgnoreCase))));

    [Theory]
    [MemberData(nameof(ManifestTools))]
    public void WrapperParameterNamesMatchManifest(string toolId)
    {
        var tool = LoadTool(toolId);
        var wrapper = WrapperParameters(tool).Select(p => p.Name).ToHashSet(StringComparer.Ordinal);
        var declared = tool.Parameters.Select(p => p.Name).ToHashSet(StringComparer.Ordinal);

        var onlyInWrapper = wrapper.Except(declared).OrderBy(n => n).ToList();
        var onlyInManifest = declared.Except(wrapper).OrderBy(n => n).ToList();

        Assert.True(onlyInWrapper.Count == 0 && onlyInManifest.Count == 0,
            $"{toolId}: parameter sets differ. Only in wrapper: [{string.Join(", ", onlyInWrapper)}]; " +
            $"only in manifest: [{string.Join(", ", onlyInManifest)}]");
    }

    [Theory]
    [MemberData(nameof(ManifestTools))]
    public void MandatoryWrapperParametersAreRequiredInManifest(string toolId)
    {
        var tool = LoadTool(toolId);
        var requiredInManifest = tool.Parameters.Where(p => p.Required).Select(p => p.Name)
            .ToHashSet(StringComparer.Ordinal);

        var notRequired = WrapperParameters(tool)
            .Where(p => p.Mandatory && !requiredInManifest.Contains(p.Name))
            .Select(p => p.Name)
            .OrderBy(n => n)
            .ToList();

        Assert.True(notRequired.Count == 0,
            $"{toolId}: wrapper declares Mandatory parameters the manifest does not mark required: " +
            $"[{string.Join(", ", notRequired)}]. A call that omits them passes broker validation and " +
            "then fails inside the JEA session.");
    }
}
