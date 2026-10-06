// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

#nullable enable

using System;
using System.Threading;
using System.Threading.Tasks;
using PasswordManagerAccess.Common;
using Shouldly;
using Xunit;

namespace PasswordManagerAccess.Test.Common;

public class AsyncContextTest
{
    [Fact]
    public async Task Try_does_not_capture_the_callers_synchronization_context()
    {
        // Arrange
        var completion = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var context = new CountingContext();
        var previousContext = SynchronizationContext.Current;
        Task<Try<int>> task;
        try
        {
            SynchronizationContext.SetSynchronizationContext(context);
            task = Try.FromResultOf(() => completion.Task);
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(previousContext);
        }

        // Act
        completion.SetResult(42);
        var result = await task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        // Assert
        result.Value.ShouldBe(42);
        context.Posts.ShouldBe(0);
    }

    // Helpers

    private sealed class CountingContext : SynchronizationContext
    {
        private int _posts;
        public int Posts => Volatile.Read(ref _posts);

        public override void Post(SendOrPostCallback callback, object? state)
        {
            Interlocked.Increment(ref _posts);
            ThreadPool.QueueUserWorkItem(_ => callback(state));
        }
    }
}
