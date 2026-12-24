using GhostFence.Safety;

namespace GhostFence.Tests;

public class RedactTests
{
    [Theory]
    [InlineData("app.exe -password hunter2", "app.exe -password ***")]
    [InlineData("app.exe --token=abc123 --x 1", "app.exe --token=*** --x 1")]
    [InlineData("tool /pwd:s3cret", "tool /pwd:***")]
    [InlineData("tool -passwd \"my pass word\" next", "tool -passwd *** next")]
    [InlineData("run --api-key AKIA123 -v", "run --api-key *** -v")]
    [InlineData("set MY_API_KEY=zzz9", "set MY_API_KEY=***")]
    [InlineData("x secret=abc", "x secret=***")]
    [InlineData("curl https://bob:p4ss@host/x", "curl https://bob:***@host/x")]
    [InlineData("curl -H \"Authorization: Bearer abcdef123456\" u", "curl -H \"Authorization: ***\" u")]
    [InlineData("send Bearer abcdef1234567890 now", "send Bearer *** now")]
    public void Secrets_are_replaced(string input, string expected) => Assert.Equal(expected, Redact.CommandLine(input));

    [Theory]
    [InlineData("notepad.exe C:\\a\\b.txt")]
    [InlineData("cmd /c dir")]
    [InlineData("app --keyboard us --keyfile x.pem")]
    [InlineData("tokenizer --token-count 5")]
    [InlineData("curl https://host:8080/path")]
    [InlineData("regedit monkey=1 turkey")]
    [InlineData("")]
    public void Ordinary_arguments_are_unchanged(string input) => Assert.Equal(input, Redact.CommandLine(input));

    [Fact] public void Null_is_empty() => Assert.Equal("", Redact.CommandLine(null));
}
