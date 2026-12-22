using Windows.Security.Credentials;

namespace NetworkScanner.Services;

/// <summary>Keeps the UniFi API key in Windows Credential Manager, not in the settings file.</summary>
public static class UniFiKeyStore
{
    private const string Resource = "NetworkScanner.UniFi";
    private const string User = "api-key";

    public static string? Read()
    {
        try
        {
            var credential = new PasswordVault().Retrieve(Resource, User);
            credential.RetrievePassword();
            return credential.Password;
        }
        catch
        {
            return null; // Retrieve throws when nothing is stored.
        }
    }

    public static void Save(string key) => new PasswordVault().Add(new PasswordCredential(Resource, User, key));

    public static void Remove()
    {
        try
        {
            var vault = new PasswordVault();
            vault.Remove(vault.Retrieve(Resource, User));
        }
        catch
        {
            // nothing stored
        }
    }
}
