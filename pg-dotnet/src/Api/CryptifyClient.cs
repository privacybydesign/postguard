using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using E4A.PostGuard.Exceptions;
using E4A.PostGuard.Models;

namespace E4A.PostGuard.Api;

internal class CryptifyClient
{
    private const int ChunkSize = 1024 * 1024; // 1 MB

    private readonly HttpClient _http;
    private readonly string _cryptifyUrl;
    private readonly string _apiKey;

    public CryptifyClient(HttpClient http, string cryptifyUrl, string apiKey)
    {
        _http = http;
        _cryptifyUrl = cryptifyUrl.TrimEnd('/');
        _apiKey = apiKey;
    }

    public async Task<string> UploadAsync(
        byte[] sealedData,
        IReadOnlyList<RecipientBuilder> recipients,
        NotifyOptions? notify,
        CancellationToken ct = default)
    {
        var recipientEmails = string.Join(",", recipients.Select(r => r.Email));

        // Step 1: Initialize upload
        var (uuid, token) = await InitUploadAsync(recipientEmails, notify, ct);

        // Step 2: Upload chunks
        var offset = 0;
        while (offset < sealedData.Length)
        {
            var chunkLen = Math.Min(ChunkSize, sealedData.Length - offset);
            var end = offset + chunkLen;
            token = await StoreChunkAsync(uuid, token, sealedData, offset, end, ct);
            offset = end;
        }

        // Step 3: Finalize
        await FinalizeUploadAsync(uuid, token, sealedData.Length, ct);

        return uuid;
    }

    private async Task<(string Uuid, string Token)> InitUploadAsync(
        string recipientEmails, NotifyOptions? notify, CancellationToken ct)
    {
        var body = new
        {
            recipient = recipientEmails,
            mailContent = notify?.Message ?? "",
            mailLang = notify?.Language ?? "EN",
            // Maps to the existing wire-level `confirm` field. Default false —
            // the upload is silent unless the caller opts in via Notify.Sender.
            confirm = notify?.Sender ?? false,
            // Default false in the SDK overrides Cryptify's server-side default
            // of true so callers get a silent upload regardless of which Cryptify
            // version they're hitting. Older Cryptify deployments simply ignore
            // the field.
            notifyRecipients = notify?.Recipients ?? false,
        };

        var request = NewRequest(HttpMethod.Post, $"{_cryptifyUrl}/fileupload/init");
        request.Content = new StringContent(
            JsonSerializer.Serialize(body),
            Encoding.UTF8,
            "application/json");

        var response = await _http.SendAsync(request, ct);
        await response.EnsureSuccessAsync();

        var json = await response.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(json);
        var uuid = doc.RootElement.GetProperty("uuid").GetString()
            ?? throw new PostGuardException("Missing uuid in init response");

        var token = GetCryptifyToken(response)
            ?? throw new PostGuardException("Missing cryptifytoken header in init response");

        return (uuid, token);
    }

    private async Task<string> StoreChunkAsync(
        string uuid, string token, byte[] data, int offset, int end, CancellationToken ct)
    {
        var request = NewRequest(HttpMethod.Put, $"{_cryptifyUrl}/fileupload/{uuid}");
        request.Content = new ByteArrayContent(data, offset, end - offset);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        // Cryptify takes the chunk length to be `end - start`, so the range end is
        // EXCLUSIVE here, not RFC 9110's inclusive last byte (cryptify/CLAUDE.md,
        // "Content-Range end byte is EXCLUSIVE"); postguard-js sends the same.
        // The inclusive form gets a 400 from the server: "Data not complete", or
        // "Incorrect Content-Range header" for a one-byte chunk.
        request.Content.Headers.Add("Content-Range", $"bytes {offset}-{end}/*");
        request.Headers.TryAddWithoutValidation("cryptifytoken", token);

        var response = await _http.SendAsync(request, ct);
        await response.EnsureSuccessAsync();

        return GetCryptifyToken(response)
            ?? throw new PostGuardException("Missing cryptifytoken header in chunk response");
    }

    private async Task FinalizeUploadAsync(
        string uuid, string token, int totalSize, CancellationToken ct)
    {
        var request = NewRequest(HttpMethod.Post, $"{_cryptifyUrl}/fileupload/finalize/{uuid}");
        request.Content = new ByteArrayContent([]);
        request.Content.Headers.Add("Content-Range", $"bytes */{totalSize}");
        request.Headers.TryAddWithoutValidation("cryptifytoken", token);

        var response = await _http.SendAsync(request, ct);
        await response.EnsureSuccessAsync();
    }

    /// <summary>
    /// A request to Cryptify carrying the sender's API key as
    /// <c>Authorization: Bearer &lt;apiKey&gt;</c>, the header <c>@e4a/pg-js</c> sends
    /// on the same three requests. Cryptify validates the key through the PKG and
    /// accounts the upload under <c>api-key:&lt;tenant&gt;</c>, which only the key's
    /// holder can reach. Without it the upload is charged to the sender address the
    /// container claims, which anyone can claim. A key Cryptify cannot validate does
    /// not fail the upload: it falls back to the default tier.
    /// </summary>
    private HttpRequestMessage NewRequest(HttpMethod method, string url)
    {
        var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _apiKey);
        return request;
    }

    private static string? GetCryptifyToken(HttpResponseMessage response)
    {
        return response.Headers.TryGetValues("cryptifytoken", out var values)
            ? values.FirstOrDefault()
            : null;
    }
}
