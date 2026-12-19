namespace WPShield.Desktop;

/// <summary>
/// Why a target is never blocked or listed, in the operator's language. The reasons are WPShield's own words
/// (<see cref="Evidence.Decisions.AddressProtection"/>), never attacker text.
/// </summary>
internal static class ProtectionReason
{
    internal static string Text(string? reason, bool spanish)
    {
        var clean = DisplayText.Clean(reason, 200);
        if (!spanish) return clean;
        string Detail(string prefix) => clean.Length > prefix.Length ? clean[prefix.Length..].Trim() : "";
        return clean switch
        {
            _ when clean.StartsWith("on the allow-list", StringComparison.Ordinal) => "en la lista de permitidas " + Detail("on the allow-list"),
            _ when clean.StartsWith("in the private range", StringComparison.Ordinal) =>
                "en un rango privado (defense.include_private es false)",
            "a loopback address" => "una dirección de loopback",
            "the unspecified address" => "la dirección no especificada",
            "a link-local address" => "una dirección de enlace local",
            "an address of this host" => "una dirección de este host",
            "contains an address of this host" => "contiene una dirección de este host",
            "the host's own addresses could not be read" => "no se pudieron leer las direcciones de este host",
            Evidence.Proposals.CloudflareRanges.Reason => "una dirección de Cloudflare, compartida por los visitantes de todos los sitios que están detrás",
            "holds a Remote Desktop session" => "tiene una sesión de Escritorio remoto",
            _ when clean.StartsWith("the Remote Desktop connections could not be read", StringComparison.Ordinal) =>
                "no se pudieron leer las conexiones de Escritorio remoto",
            _ when clean.StartsWith("connected to Remote Desktop", StringComparison.Ordinal) => "conectada a Escritorio remoto",
            _ => clean
        };
    }
}
