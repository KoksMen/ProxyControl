using System.Text.Json;
using System.Text.Json.Nodes;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket13dRegressionTests
{
    private static ProxyProfile ValidProfile(string id = "p1") => new(
        ProfileId: id,
        Name: $"Server {id}",
        Protocol: ProfileProtocol.VLess,
        Host: "203.0.113.10",
        Port: 443,
        IsEnabled: true,
        Password: "11111111-1111-1111-1111-111111111111",
        Encryption: "none");

    [Fact]
    public async Task PendingRestart_ScheduledAndExpiredBlockRules_DoNotCreate24x7BlockOverlay_AndRespectScheduleAndExpiry()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13d-sched-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-fw-13d-{Guid.NewGuid():N}";
        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
            {
                Applied = true,
                DryRunMode = true
            }, IpcFraming.JsonOptions))));
        fwServer.Start();
        try
        {
            var now = DateTimeOffset.Now;
            var scheduledOutsideWindowStart = now.AddHours(-3).TimeOfDay;
            var scheduledOutsideWindowEnd = now.AddHours(-2).TimeOfDay;
            if (scheduledOutsideWindowStart > scheduledOutsideWindowEnd)
            {
                scheduledOutsideWindowStart = new TimeSpan(1, 0, 0);
                scheduledOutsideWindowEnd = new TimeSpan(2, 0, 0);
                if (now.TimeOfDay >= scheduledOutsideWindowStart && now.TimeOfDay <= scheduledOutsideWindowEnd)
                {
                    scheduledOutsideWindowStart = new TimeSpan(14, 0, 0);
                    scheduledOutsideWindowEnd = new TimeSpan(15, 0, 0);
                }
            }

            var active = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                Profiles = new[] { ValidProfile() },
                FirewallRules = new[]
                {
                    new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                },
                Apps = new[] { new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Direct)) },
                ProxyRules = new[]
                {
                    new PolicyRule("r-perm-block", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "perm.test", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Proxy)
                },
                BlockOverlays = new[]
                {
                    new BlockOverlayEntry("overlay-r-perm-block", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "perm.test", now.AddMinutes(-5))
                }
            };

            // 1. ClassifyChanges unit check: scheduled and expired Block rules must NOT produce BlockOverlayEntry
            var proposedUnit = active with
            {
                ProxyRules = new[]
                {
                    new PolicyRule(
                        "r-sched-block",
                        RuleScopeKind.App,
                        "chrome.exe",
                        DestinationMatchKind.ExactDomain,
                        "sched.test",
                        new RouteDecision(RouteAction.Block),
                        IsScheduleEnabled: true,
                        ScheduleStart: new TimeSpan(9, 0, 0),
                        ScheduleEnd: new TimeSpan(10, 0, 0),
                        Origin: PolicyRuleOrigin.Proxy),
                    new PolicyRule(
                        "r-expired-block",
                        RuleScopeKind.App,
                        "chrome.exe",
                        DestinationMatchKind.ExactDomain,
                        "expired.test",
                        new RouteDecision(RouteAction.Block),
                        ExpiresAtUtc: now.AddMinutes(-10),
                        Origin: PolicyRuleOrigin.Proxy)
                }
            };

            PolicyChangeClassification diff = PolicyEvaluator.ClassifyChanges(active, proposedUnit, now);
            Assert.Empty(diff.ImmediateBlockChanges);
            Assert.True(diff.RequiresTunnelRestart);

            // 2. Coordinator PendingRestart lifecycle:
            //    Seed effective policy with permanent block rule + its overlay, then edit it to be scheduled & add an expired block rule
            var store = new PolicyStore(tempDir);
            store.SaveEffective(active);

            using var coord = new PolicyCoordinator(
                store,
                new NamedPipeIpcClient(pipeName, "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coord.InitializeAsync();

            var edited = active with
            {
                ProxyRules = new[]
                {
                    new PolicyRule(
                        "r-perm-block",
                        RuleScopeKind.App,
                        "chrome.exe",
                        DestinationMatchKind.ExactDomain,
                        "perm.test",
                        new RouteDecision(RouteAction.Block),
                        IsScheduleEnabled: true,
                        ScheduleStart: scheduledOutsideWindowStart,
                        ScheduleEnd: scheduledOutsideWindowEnd,
                        Origin: PolicyRuleOrigin.Proxy),
                    new PolicyRule(
                        "r-expired-block",
                        RuleScopeKind.App,
                        "chrome.exe",
                        DestinationMatchKind.ExactDomain,
                        "expired.test",
                        new RouteDecision(RouteAction.Block),
                        ExpiresAtUtc: now.AddMinutes(-10),
                        Origin: PolicyRuleOrigin.Proxy)
                }
            };

            PolicyStateEnvelopeDto draftState = await coord.SaveDraftAsync(edited, "13d-sched-draft", CancellationToken.None);
            Assert.Equal(0, draftState.ActiveBlockOverlayCount);
            Assert.True(draftState.HasPendingRestart);

            // Expired rule must NOT block
            CoordinatorSimulationResultDto expiredSim = coord.EvaluateConnection(new PolicySimulateRequestDto
            {
                AppId = "chrome.exe",
                Destination = "expired.test"
            });
            Assert.Equal("Direct", expiredSim.Action);
            Assert.False(expiredSim.AppliedFromBlockOverlay);

            // After ApplyAndRestart, scheduled rule respects its schedule (not blocking outside window)
            var (ok, _, err, _) = await coord.ApplyAndRestartAsync("13d-sched-apply", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(ok, err);

            CoordinatorSimulationResultDto outsideSim = coord.EvaluateConnection(new PolicySimulateRequestDto
            {
                AppId = "chrome.exe",
                Destination = "perm.test"
            });
            Assert.Equal("Direct", outsideSim.Action);
        }
        finally
        {
            await fwServer.StopAsync();
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void FutureExpiringBlockOverlay_StopsBlockingAfterExpiry_InEvaluatorAndWfp()
    {
        var t0 = new DateTimeOffset(2026, 12, 11, 10, 0, 0, TimeSpan.Zero);
        var expiry = t0.AddMinutes(30);

        var active = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[] { new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Direct)) }
        };
        var proposed = active with
        {
            ProxyRules = new[]
            {
                new PolicyRule("r-temp-block", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "temp.test", new RouteDecision(RouteAction.Block), ExpiresAtUtc: expiry, Origin: PolicyRuleOrigin.Proxy)
            }
        };

        PolicyChangeClassification diff = PolicyEvaluator.ClassifyChanges(active, proposed, t0);
        BlockOverlayEntry overlay = Assert.Single(diff.ImmediateBlockChanges);
        Assert.Equal(expiry, overlay.ExpiresAtUtc);

        var withOverlay = active with { BlockOverlays = new[] { overlay } };
        var eval = new PolicyEvaluator(withOverlay);

        // Before expiry -> blocked by overlay
        PolicyEvaluationResult before = eval.Evaluate(new ConnectionQuery("chrome.exe", "temp.test"), hasPendingRestart: true, now: t0.AddMinutes(10));
        Assert.Equal(RouteAction.Block, before.Action);
        Assert.True(before.AppliedFromBlockOverlay);

        // At/after expiry -> overlay no longer blocks!
        PolicyEvaluationResult after = eval.Evaluate(new ConnectionQuery("chrome.exe", "temp.test"), hasPendingRestart: true, now: expiry);
        Assert.Equal(RouteAction.Direct, after.Action);
        Assert.False(after.AppliedFromBlockOverlay);

        // CompileFirewallPlan at/after expiry must not emit expired overlay
        var globalExpiredOverlay = new BlockOverlayEntry("ov-g", RuleScopeKind.Global, null, DestinationMatchKind.ExactIp, "198.51.100.77", t0, ExpiresAtUtc: expiry);
        var plan = PolicyCoordinator.CompileFirewallPlan(
            active with { BlockOverlays = new[] { globalExpiredOverlay } },
            simulateFailure: false,
            now: expiry);
        Assert.Empty(plan.BlockOverlayRules);
    }

    [Fact]
    public void ClassifyChanges_TracksManualConflictWinners_AndSystemExceptions_AndIgnoresProfileGroupOrder()
    {
        var p1 = ValidProfile("p1");
        var p2 = ValidProfile("p2");
        var g1 = new PolicyGroup("g1", "Group 1");
        var g2 = new PolicyGroup("g2", "Group 2");
        string conflictKey = PolicyEvaluator.BuildConflictKey(RuleScopeKind.App, "chrome.exe", new[] { "r1", "r2" });

        var active = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { p1, p2 },
            Groups = new[] { g1, g2 },
            EnabledSystemExceptions = new[] { FirewallSystemException.Dns, FirewallSystemException.Dhcp },
            ManualConflictWinners = null
        };

        // 1. Reordered Profiles, Groups, EnabledSystemExceptions, and null vs empty ManualConflictWinners => NO pending restart
        var reordered = active with
        {
            Profiles = new[] { p2, p1 },
            Groups = new[] { g2, g1 },
            EnabledSystemExceptions = new[] { FirewallSystemException.Dhcp, FirewallSystemException.Dns },
            ManualConflictWinners = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        };

        PolicyChangeClassification noChange = PolicyEvaluator.ClassifyChanges(active, reordered);
        Assert.False(noChange.RequiresTunnelRestart);
        Assert.Empty(noChange.PendingRestartReasons);

        // 2. Changing ManualConflictWinners => RequiresTunnelRestart = true
        var withWinner = active with
        {
            ManualConflictWinners = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [conflictKey] = "r2"
            }
        };
        PolicyChangeClassification winnerDiff = PolicyEvaluator.ClassifyChanges(active, withWinner);
        Assert.True(winnerDiff.RequiresTunnelRestart);

        // 3. Changing EnabledSystemExceptions => RequiresTunnelRestart = true
        var withDifferentSysEx = active with
        {
            EnabledSystemExceptions = new[] { FirewallSystemException.Dns }
        };
        PolicyChangeClassification sysExDiff = PolicyEvaluator.ClassifyChanges(active, withDifferentSysEx);
        Assert.True(sysExDiff.RequiresTunnelRestart);
    }

    [Fact]
    public async Task PendingRestart_ManualConflictResolution_RaisesPendingRestart_AndClearsConflictBlockAfterApply()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13d-conflict-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-fw-13d-c-{Guid.NewGuid():N}";
        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
            {
                Applied = true,
                DryRunMode = true
            }, IpcFraming.JsonOptions))));
        fwServer.Start();
        try
        {
            var initial = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                RuleApplicationMode = RuleApplicationMode.PendingRestart,
                Profiles = new[] { ValidProfile("p1") },
                FirewallRules = new[]
                {
                    new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                },
                ProxyRules = new[]
                {
                    new PolicyRule("r-direct", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                    new PolicyRule("r-proxy", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy)
                }
            };
            var store = new PolicyStore(tempDir);
            store.SaveEffective(initial);

            using var coord = new PolicyCoordinator(
                store,
                new NamedPipeIpcClient(pipeName, "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coord.InitializeAsync();

            // Initially blocked by ConflictBlock
            CoordinatorSimulationResultDto beforeResolve = coord.EvaluateConnection(new PolicySimulateRequestDto
            {
                AppId = "chrome.exe",
                Destination = "example.com"
            });
            Assert.Equal("Block", beforeResolve.Action);
            Assert.Equal((int)PriorityLevel.ConflictBlock, beforeResolve.WinningLevel);

            // Resolve conflict via RulesNextViewModel in PendingRestart mode -> must raise HasPendingRestart!
            var vm = new ProxyControl.ViewModels.RulesNextViewModel(coord);
            try
            {
                await vm.LoadAsync();
                var conflictVm = Assert.Single(vm.Conflicts);
                conflictVm.ManualWinnerRuleId = "r-proxy";
                await vm.ResolveConflictAsync(conflictVm);

                Assert.True(vm.HasPendingRestart);
                Assert.NotEmpty(vm.PendingRestartReasons);

                // Apply pending changes -> clears Conflict (Block) and routes via chosen winner r-proxy
                await vm.ApplyPendingChangesAsync();
                Assert.False(vm.HasPendingRestart);

                CoordinatorSimulationResultDto afterApply = coord.EvaluateConnection(new PolicySimulateRequestDto
                {
                    AppId = "chrome.exe",
                    Destination = "example.com"
                });
                Assert.Equal("Proxy", afterApply.Action);
                Assert.Equal("p1", afterApply.ProfileId);
                Assert.Equal("r-proxy", afterApply.WinningRuleId);
            }
            finally
            {
                vm.Dispose();
            }
        }
        finally
        {
            await fwServer.StopAsync();
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void DetectConflicts_NormalizesExeSuffixForIncompleteAppNames_AndResolvesWithManualWinner()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { ValidProfile("p1") },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-mytool", RuleScopeKind.App, "mytool.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-no-exe", RuleScopeKind.App, "mytool", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-with-exe", RuleScopeKind.App, "mytool.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var eval = new PolicyEvaluator(policy);
        PolicyValidationResult validation = eval.Validate();

        PolicyConflict conflict = Assert.Single(validation.Conflicts, c => c.Code == "DuplicateRuleDifferentDecision");
        Assert.Equal(2, conflict.ConflictingRuleIds.Count);
        Assert.Contains("r-no-exe", conflict.ConflictingRuleIds);
        Assert.Contains("r-with-exe", conflict.ConflictingRuleIds);

        // Both BuildConflictKey("mytool") and BuildConflictKey("mytool.exe") produce the same key
        Assert.Equal(
            PolicyEvaluator.BuildConflictKey(RuleScopeKind.App, "mytool", new[] { "r-no-exe", "r-with-exe" }),
            PolicyEvaluator.BuildConflictKey(RuleScopeKind.App, "mytool.exe", new[] { "r-no-exe", "r-with-exe" }));

        // Manual resolution using ConflictId resolves runtime evaluation for both "mytool" and "C:\Apps\mytool.exe"
        var resolved = policy with
        {
            ManualConflictWinners = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [conflict.ConflictId] = "r-with-exe"
            }
        };
        var resolvedEval = new PolicyEvaluator(resolved);
        Assert.Equal(RouteAction.Proxy, resolvedEval.Evaluate(new ConnectionQuery("mytool", "example.com")).Action);
        Assert.Equal(RouteAction.Proxy, resolvedEval.Evaluate(new ConnectionQuery(@"C:\Apps\mytool.exe", "example.com")).Action);
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now.ToUniversalTime();
        public override TimeZoneInfo LocalTimeZone => TimeZoneInfo.Utc;
    }

    [Fact]
    public void DetectConflicts_ChecksScheduleAndExpirationOverlap_NoFalsePositivesForDisjointWindows()
    {
        var tuesdayMorning = new DateTimeOffset(2026, 12, 8, 10, 0, 0, TimeSpan.Zero); // Tuesday

        var disjointPolicy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { ValidProfile("p1") },
            Rules = new[]
            {
                // Daytime vs Nighttime (non-overlapping)
                new PolicyRule("r-day", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "split.test", new RouteDecision(RouteAction.Direct),
                    IsScheduleEnabled: true, ScheduleStart: new TimeSpan(9, 0, 0), ScheduleEnd: new TimeSpan(18, 0, 0)),
                new PolicyRule("r-night", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "split.test", new RouteDecision(RouteAction.Proxy, "p1"),
                    IsScheduleEnabled: true, ScheduleStart: new TimeSpan(22, 0, 0), ScheduleEnd: new TimeSpan(6, 0, 0)),

                // Tuesday vs Wednesday (non-overlapping)
                new PolicyRule("r-tue", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "days.test", new RouteDecision(RouteAction.Direct),
                    IsScheduleEnabled: true, ScheduleStart: new TimeSpan(9, 0, 0), ScheduleEnd: new TimeSpan(17, 0, 0), ScheduleDays: new[] { DayOfWeek.Tuesday }),
                new PolicyRule("r-wed", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "days.test", new RouteDecision(RouteAction.Proxy, "p1"),
                    IsScheduleEnabled: true, ScheduleStart: new TimeSpan(9, 0, 0), ScheduleEnd: new TimeSpan(17, 0, 0), ScheduleDays: new[] { DayOfWeek.Wednesday }),

                // Overnight Tue 22:00 - Wed 06:00 vs Tue 01:00 - 05:00 (non-overlapping!)
                new PolicyRule("r-tue-overnight", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "overnight.test", new RouteDecision(RouteAction.Direct),
                    IsScheduleEnabled: true, ScheduleStart: new TimeSpan(22, 0, 0), ScheduleEnd: new TimeSpan(6, 0, 0), ScheduleDays: new[] { DayOfWeek.Tuesday }),
                new PolicyRule("r-tue-early", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "overnight.test", new RouteDecision(RouteAction.Proxy, "p1"),
                    IsScheduleEnabled: true, ScheduleStart: new TimeSpan(1, 0, 0), ScheduleEnd: new TimeSpan(5, 0, 0), ScheduleDays: new[] { DayOfWeek.Tuesday }),

                // Active vs already-expired rule (non-overlapping)
                new PolicyRule("r-active", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "exp.test", new RouteDecision(RouteAction.Direct)),
                new PolicyRule("r-expired", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "exp.test", new RouteDecision(RouteAction.Proxy, "p1"),
                    ExpiresAtUtc: tuesdayMorning.AddMinutes(-1))
            }
        };

        var disjointEval = new PolicyEvaluator(disjointPolicy, new FixedClock(tuesdayMorning));
        Assert.False(disjointEval.Validate().HasConflicts);

        // Overlapping schedules (Tue 22:00-06:00 overlaps Wed 01:00-05:00) MUST still be detected as a conflict
        var overlappingPolicy = disjointPolicy with
        {
            Rules = new[]
            {
                new PolicyRule("r-tue-overnight", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "overlap.test", new RouteDecision(RouteAction.Direct),
                    IsScheduleEnabled: true, ScheduleStart: new TimeSpan(22, 0, 0), ScheduleEnd: new TimeSpan(6, 0, 0), ScheduleDays: new[] { DayOfWeek.Tuesday }),
                new PolicyRule("r-wed-early", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "overlap.test", new RouteDecision(RouteAction.Proxy, "p1"),
                    IsScheduleEnabled: true, ScheduleStart: new TimeSpan(1, 0, 0), ScheduleEnd: new TimeSpan(5, 0, 0), ScheduleDays: new[] { DayOfWeek.Wednesday }),
                // Non-overlapping daytime rule in same bucket must NOT be dragged into ConflictingRuleIds
                new PolicyRule("r-wed-noon", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "overlap.test", new RouteDecision(RouteAction.Direct),
                    IsScheduleEnabled: true, ScheduleStart: new TimeSpan(12, 0, 0), ScheduleEnd: new TimeSpan(14, 0, 0), ScheduleDays: new[] { DayOfWeek.Wednesday })
            }
        };

        var overlapEval = new PolicyEvaluator(overlappingPolicy, new FixedClock(tuesdayMorning));
        PolicyConflict conflict = Assert.Single(overlapEval.Validate().Conflicts);
        Assert.Equal(new[] { "r-tue-overnight", "r-wed-early" }, conflict.ConflictingRuleIds.OrderBy(x => x).ToArray());
    }

    [Fact]
    public void ModeDerivedAppDefault_BeatsLevel8GlobalRules_WhilePreservingLevel6And7GroupInheritance()
    {
        var profile = ValidProfile("p1");
        var blackListPolicy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            ListMode = PolicyListMode.BlackList,
            GlobalTransportMode = TransportMode.TunOnly,
            DefaultProxyProfileId = "p1",
            Profiles = new[] { profile },
            FirewallRules = new[]
            {
                new PolicyRule("fw-ungrouped", RuleScopeKind.App, "ungrouped.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-emptygrp", RuleScopeKind.App, "emptygrp.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-directgrp", RuleScopeKind.App, "directgrp.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Groups = new[]
            {
                new PolicyGroup("grp-direct", "DirectGroup", DefaultRoute: new RouteDecision(RouteAction.Direct)),
                new PolicyGroup("grp-empty", "EmptyGroup", DefaultRoute: null)
            },
            Apps = new[]
            {
                new AppPolicyEntry("ungrouped.exe", "Ungrouped", Array.Empty<string>(), DefaultRoute: null),
                new AppPolicyEntry("emptygrp.exe", "EmptyGrpApp", new[] { "grp-empty" }, DefaultRoute: null),
                new AppPolicyEntry("directgrp.exe", "DirectGrpApp", new[] { "grp-direct" }, DefaultRoute: null)
            },
            ProxyRules = new[]
            {
                // Level 8 Global Direct rule (must NOT override App Mode-derived default)
                new PolicyRule("r-global-direct", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "corp.local", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                // Level 6 Group destination rule (must still win over Mode default)
                new PolicyRule("r-grp-proxy", RuleScopeKind.Group, "grp-empty", DestinationMatchKind.ExactDomain, "grp-proxy.test", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy),
                // Level 8 Global conflict (must NOT block apps covered by Mode default)
                new PolicyRule("r-g-c1", RuleScopeKind.Global, null, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-g-c2", RuleScopeKind.Global, null, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var blEval = new PolicyEvaluator(blackListPolicy);

        // BlackList mode default (Proxy) beats Level 8 Global Direct AND is unaffected by Level 8 Global conflict
        PolicyEvaluationResult blRes = blEval.Evaluate(new ConnectionQuery("ungrouped.exe", "corp.local"));
        Assert.Equal(RouteAction.Proxy, blRes.Action);
        Assert.Equal(PriorityLevel.AppDefault, blRes.WinningLevel);
        Assert.Equal("BlackListModeDefaultProxy", blRes.ReasonCode);

        PolicyEvaluationResult emptyGrpRes = blEval.Evaluate(new ConnectionQuery("emptygrp.exe", "corp.local"));
        Assert.Equal(RouteAction.Proxy, emptyGrpRes.Action);
        Assert.Equal(PriorityLevel.AppDefault, emptyGrpRes.WinningLevel);

        // 15c: PolicyGroup is dormant; grp-direct member without App.DefaultRoute falls back to BlackList mode default (Proxy)
        PolicyEvaluationResult grpDefaultRes = blEval.Evaluate(new ConnectionQuery("directgrp.exe", "example.com"));
        Assert.Equal(RouteAction.Proxy, grpDefaultRes.Action);
        Assert.Equal(PriorityLevel.AppDefault, grpDefaultRes.WinningLevel);

        // WhiteList mode default (Direct) beats Level 8 Global Proxy
        var whiteListPolicy = blackListPolicy with
        {
            ListMode = PolicyListMode.WhiteList,
            ProxyRules = new[]
            {
                new PolicyRule("r-global-proxy", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "blocked-by-isp.test", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy)
            },
            Rules = new[]
            {
                new PolicyRule("r-global-proxy", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "blocked-by-isp.test", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy)
            }
        };
        var wlEval = new PolicyEvaluator(whiteListPolicy);
        PolicyEvaluationResult wlRes = wlEval.Evaluate(new ConnectionQuery("ungrouped.exe", "blocked-by-isp.test"));
        Assert.Equal(RouteAction.Direct, wlRes.Action);
        Assert.Equal(PriorityLevel.AppDefault, wlRes.WinningLevel);
        Assert.Equal("WhiteListModeDefaultDirect", wlRes.ReasonCode);

        // Core config generators must also place Mode default before Level 8 Global rules
        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.TunOnly),
            whiteListPolicy);
        JsonArray sbRules = JsonNode.Parse(sbJson)!["route"]!["rules"]!.AsArray();
        int modeDefaultIdx = -1;
        int globalProxyIdx = -1;
        for (int i = 0; i < sbRules.Count; i++)
        {
            JsonObject r = sbRules[i]!.AsObject();
            if (modeDefaultIdx < 0
                && r["process_name"]?.AsArray().Any(p => p?.GetValue<string>() == "ungrouped.exe") == true
                && r["outbound"]?.GetValue<string>() == "direct")
            {
                modeDefaultIdx = i;
            }
            if (globalProxyIdx < 0
                && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "blocked-by-isp.test") == true
                && r["outbound"]?.GetValue<string>() == "proxy")
            {
                globalProxyIdx = i;
            }
        }
        Assert.True(modeDefaultIdx >= 0);
        Assert.True(globalProxyIdx >= 0);
        Assert.True(modeDefaultIdx < globalProxyIdx, "Mode default for app must precede Level 8 Global Direct/Proxy rules in sing-box config.");
    }

    [Theory]
    [InlineData(TransportMode.TunOnly)]
    [InlineData(TransportMode.Mixed)]
    [InlineData(TransportMode.ProxyOnly)]
    public void CompileFirewallPlan_BrokenDisabledOrUnpinnedProxyDefaults_NeverEmitAllowWildcard(TransportMode transportMode)
    {
        var disabledProfile = ValidProfile("p-disabled") with { IsEnabled = false };
        var unpinnedSub = ValidProfile("p-unpinned") with { SubscriptionId = "sub-1", IsPinned = false };

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = transportMode,
            Profiles = new[] { disabledProfile, unpinnedSub },
            Groups = new[]
            {
                new PolicyGroup("grp-missing", "MissingGrp", DefaultRoute: new RouteDecision(RouteAction.Proxy, "no-such-profile")),
                new PolicyGroup("grp-unpinned", "UnpinnedGrp", DefaultRoute: new RouteDecision(RouteAction.Proxy, "p-unpinned"))
            },
            Apps = new[]
            {
                new AppPolicyEntry(@"C:\Apps\missing.exe", "MissingApp", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "no-such-profile")),
                new AppPolicyEntry(@"C:\Apps\disabled.exe", "DisabledApp", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "p-disabled")),
                new AppPolicyEntry(@"C:\Apps\unpinned.exe", "UnpinnedApp", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "p-unpinned")),
                new AppPolicyEntry(@"C:\Apps\grp-missing.exe", "GrpMissingApp", new[] { "grp-missing" }, DefaultRoute: null),
                new AppPolicyEntry(@"C:\Apps\grp-unpinned.exe", "GrpUnpinnedApp", new[] { "grp-unpinned" }, DefaultRoute: null)
            }
        };

        FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(policy, simulateFailure: false, activeCoreExePath: @"C:\Cores\sing-box.exe");
        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        foreach (string appPath in policy.Apps.Select(a => a.AppId))
        {
            Assert.DoesNotContain(compiled.Filters, f =>
                f.Action == FirewallRuleAction.Allow
                && string.Equals(f.AppPath, appPath, StringComparison.OrdinalIgnoreCase));
        }

        // 16c: WFP ignores Apps/ProxyProfiles in Normal mode (unpermitted apps never emit Allow wildcard).
        // Explicit FireWall Block / unresolved FireWall conflicts still emit WeightBlockRule in Normal and AllowOutgoing.
        var fwBlockedPolicy = policy with
        {
            FirewallRules = policy.Apps.Select((a, idx) => new PolicyRule(
                $"fw-blk-{idx}",
                RuleScopeKind.App,
                a.AppId,
                DestinationMatchKind.Any,
                "*",
                new RouteDecision(RouteAction.Block),
                Origin: PolicyRuleOrigin.Firewall)).ToArray()
        };
        FirewallPlanDto fwBlockedPlan = PolicyCoordinator.CompileFirewallPlan(fwBlockedPolicy, simulateFailure: false, activeCoreExePath: @"C:\Cores\sing-box.exe");
        WfpCompiledPlan fwBlockedCompiled = WfpFilterPlanCompiler.Compile(fwBlockedPlan, fileExists: _ => true);

        foreach (string appPath in policy.Apps.Select(a => a.AppId))
        {
            Assert.Contains(fwBlockedCompiled.Filters, f =>
                f.Action == FirewallRuleAction.Block
                && f.Weight == WfpFilterPlanCompiler.WeightBlockRule
                && string.Equals(f.AppPath, appPath, StringComparison.OrdinalIgnoreCase));
        }

        // Also verify AllowOutgoing emits explicit Block for FireWall Block rules
        FirewallPlanDto allowOutPlan = PolicyCoordinator.CompileFirewallPlan(
            fwBlockedPolicy with { ProtectionMode = FirewallProtectionMode.AllowOutgoing },
            simulateFailure: false,
            activeCoreExePath: @"C:\Cores\sing-box.exe");
        WfpCompiledPlan allowOutCompiled = WfpFilterPlanCompiler.Compile(allowOutPlan, fileExists: _ => true);
        foreach (string appPath in policy.Apps.Select(a => a.AppId))
        {
            Assert.Contains(allowOutCompiled.Filters, f =>
                f.Action == FirewallRuleAction.Block
                && string.Equals(f.AppPath, appPath, StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public void CompileFirewallPlan_AllowOutgoing_ProxyOnly_BlocksDirectInternetBypass_WhileAllowingLoopbackLocalProxy()
    {
        var validProfile = ValidProfile("p1");
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.AllowOutgoing,
            GlobalTransportMode = TransportMode.ProxyOnly,
            DefaultProxyProfileId = "p1",
            Profiles = new[] { validProfile },
            FirewallRules = new[]
            {
                new PolicyRule("fw-proxyonly-app", RuleScopeKind.App, @"C:\Apps\proxyonly-app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[]
            {
                new AppPolicyEntry(@"C:\Apps\proxyonly-app.exe", "ProxyOnlyApp", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "p1"))
            }
        };

        FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(policy, simulateFailure: false, activeCoreExePath: @"C:\Cores\sing-box.exe");
        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        WfpFilterSpec bypassBlock = Assert.Single(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Action == FirewallRuleAction.Block
            && string.Equals(f.AppPath, @"C:\Apps\proxyonly-app.exe", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(WfpFilterPlanCompiler.WeightProxyOnlyBypassBlock, bypassBlock.Weight);
        Assert.True(bypassBlock.Weight > WfpFilterPlanCompiler.WeightAllowRule);

        var loopbackAllows = compiled.Filters.Where(f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Action == FirewallRuleAction.Allow
            && f.RemoteAddress == "127.0.0.1"
            && f.RemotePort == 8000).ToList();
        Assert.Equal(2, loopbackAllows.Count);
        Assert.All(loopbackAllows, f =>
        {
            Assert.Equal(WfpFilterPlanCompiler.WeightLoopbackProxyAllow, f.Weight);
            Assert.True(f.Weight > bypassBlock.Weight);
        });
    }

    [Fact]
    public void CompileFirewallPlan_ProxyOnlyMode_DoesNotOpenDirectInternetBypass_ForProxyAppsOrRules()
    {
        var validProfile = ValidProfile("p1");
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.ProxyOnly,
            DefaultProxyProfileId = "p1",
            Profiles = new[] { validProfile },
            Groups = new[]
            {
                new PolicyGroup("grp-proxy", "ProxyGrp", DefaultRoute: new RouteDecision(RouteAction.Proxy, "p1"))
            },
            FirewallRules = new[]
            {
                new PolicyRule("fw-proxyonly-app", RuleScopeKind.App, @"C:\Apps\proxyonly-app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-proxyonly-grp", RuleScopeKind.App, @"C:\Apps\proxyonly-grp.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-proxyonly-rule", RuleScopeKind.App, @"C:\Apps\proxyonly-rule.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[]
            {
                new AppPolicyEntry(@"C:\Apps\proxyonly-app.exe", "ProxyOnlyApp", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "p1")),
                new AppPolicyEntry(@"C:\Apps\proxyonly-grp.exe", "ProxyOnlyGrpApp", new[] { "grp-proxy" }, DefaultRoute: null),
                new AppPolicyEntry(@"C:\Apps\tun-override.exe", "TunOverrideApp", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "p1"), TransportOverride: TransportMode.TunOnly),
                new AppPolicyEntry(@"C:\Apps\direct-app.exe", "DirectApp", Array.Empty<string>(), new RouteDecision(RouteAction.Direct))
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-app-proxy-ip", RuleScopeKind.App, @"C:\Apps\proxyonly-rule.exe", DestinationMatchKind.ExactIp, "93.184.216.34", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-global-proxy-ip", RuleScopeKind.Global, null, DestinationMatchKind.ExactIp, "198.51.100.44", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(policy, simulateFailure: false, activeCoreExePath: @"C:\Cores\sing-box.exe");
        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        // ProxyOnly apps/rules MUST NOT get direct Internet Allow filters in WFP (only narrow app-scoped loopback proxy/DNS)
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, @"C:\Apps\proxyonly-app.exe", StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress is not ("127.0.0.1" or "::1"));
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, @"C:\Apps\proxyonly-grp.exe", StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress is not ("127.0.0.1" or "::1"));
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, @"C:\Apps\proxyonly-rule.exe", StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress is not ("127.0.0.1" or "::1"));
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && f.RemoteAddress == "198.51.100.44");

        // Loopback local proxy endpoint IS allowed narrowly for ProxyOnly apps so they can connect to 127.0.0.1:8000 (not globally!)
        Assert.Contains(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, @"C:\Apps\proxyonly-app.exe", StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress == "127.0.0.1"
            && f.RemotePort == 8000);
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.IsNullOrWhiteSpace(f.AppPath)
            && f.RemoteAddress == "127.0.0.1"
            && f.RemotePort == 8000);

        // 16c: WFP ignores Apps (even TransportOverride = TunOnly or Direct) without FirewallRules.
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, @"C:\Apps\tun-override.exe", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, @"C:\Apps\direct-app.exe", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void AppAndGroupDefaultRoutes_SupportTrafficDirection_InEvaluatorCoreAndWfp()
    {
        var profile = ValidProfile("p1");
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.TunOnly,
            ListMode = PolicyListMode.WhiteList,
            Profiles = new[] { profile },
            FirewallRules = new[]
            {
                new PolicyRule("fw-out-only", RuleScopeKind.App, @"C:\Apps\out-only.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Outbound, Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-grp-member", RuleScopeKind.App, @"C:\Apps\grp-member.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Groups = new[]
            {
                new PolicyGroup("grp-in", "InboundGroup", DefaultRoute: new RouteDecision(RouteAction.Direct), DefaultRouteDirection: TrafficDirection.Inbound)
            },
            Apps = new[]
            {
                new AppPolicyEntry(@"C:\Apps\out-only.exe", "OutOnly", Array.Empty<string>(), new RouteDecision(RouteAction.Direct), DefaultRouteDirection: TrafficDirection.Outbound),
                new AppPolicyEntry(@"C:\Apps\grp-member.exe", "GrpMember", new[] { "grp-in" }, DefaultRoute: null)
            }
        };

        var eval = new PolicyEvaluator(policy);

        // out-only.exe: Outbound Direct, Inbound DefaultDeny
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery(@"C:\Apps\out-only.exe", "example.com", Direction: TrafficDirection.Outbound)).Action);
        Assert.Equal(RouteAction.Block, eval.Evaluate(new ConnectionQuery(@"C:\Apps\out-only.exe", "example.com", Direction: TrafficDirection.Inbound)).Action);

        // grp-member.exe: 15c retires PolicyGroup inheritance; in Normal+WhiteList without explicit App.DefaultRoute, mode default is Direct (Outbound)
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery(@"C:\Apps\grp-member.exe", "example.com", Direction: TrafficDirection.Outbound)).Action);

        // WFP filters must honor Outbound-only / Inbound-only layers
        FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(policy, simulateFailure: false, activeCoreExePath: @"C:\Cores\sing-box.exe");
        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        var outOnlyFilters = compiled.Filters.Where(f => string.Equals(f.AppPath, @"C:\Apps\out-only.exe", StringComparison.OrdinalIgnoreCase)).ToList();
        Assert.Equal(2, outOnlyFilters.Count);
        Assert.Contains(outOnlyFilters, f => f.Layer == WfpLayerKind.AleAuthConnectV4);
        Assert.Contains(outOnlyFilters, f => f.Layer == WfpLayerKind.AleAuthConnectV6);
        Assert.DoesNotContain(outOnlyFilters, f => f.Layer is WfpLayerKind.AleAuthRecvAcceptV4 or WfpLayerKind.AleAuthRecvAcceptV6);

        // Explicit app without DefaultRoute gets WhiteList Direct WFP Allow rules instead of being blocked in Normal mode
        var memberFilters = compiled.Filters.Where(f => string.Equals(f.AppPath, @"C:\Apps\grp-member.exe", StringComparison.OrdinalIgnoreCase)).ToList();
        Assert.Equal(4, memberFilters.Count);
        Assert.Contains(memberFilters, f => f.Layer == WfpLayerKind.AleAuthConnectV4 && f.Action == FirewallRuleAction.Allow);
        Assert.Contains(memberFilters, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV4 && f.Action == FirewallRuleAction.Allow);
    }
}
