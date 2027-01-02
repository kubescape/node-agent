# File Integrity Monitoring (FIM) Configuration Guide

This document describes how to configure File Integrity Monitoring (FIM) in the Kubescape Node Agent.

## Overview

The FIM system monitors file system changes and can detect unauthorized modifications, creations, deletions, and other file operations. It has two backends: `fanotify` (default) and `periodic`. When fanotify cannot be used, node-agent logs a warning and uses the periodic scanner.

## Configuration Structure

FIM is enabled with `fimEnabled` and configured in the `fim` section of the main configuration file (`config.json`):

```json
{
  "fimEnabled": true,
  "fim": {
    "backendConfig": {...},
    "directories": [...],
    "batchConfig": {...},
    "dedupConfig": {...},
    "exporters": {...}
  }
}
```

## Configuration Options

### 1. Enable/Disable FIM

```json
{
  "fimEnabled": true,
  "fim": {
    "directories": [
      {
        "path": "/etc",
        "onCreate": true,
        "onChange": true,
        "onRemove": true,
        "onRename": true,
        "onChmod": true,
        "onMove": true
      }
    ],
    "exporters": {
      "stdoutExporter": true
    }
  }
}
```

- **`fimEnabled`** (boolean): Set to `true` to enable FIM monitoring, `false` to disable it. It needs at least one directory and one exporter, or node-agent stops at the start.
- **`backendConfig.backendType`** (string): `fanotify` (default) or `periodic`.

| | `fanotify` | `periodic` |
|---|---|---|
| Sees a change | at once | at the next scan, every 5 minutes by default (`periodicConfig.scanInterval`) |
| Subdirectories of a `path` | not monitored | monitored, 10 levels by default |
| Event contains | the ID of the process that made the change, no file hash | the file hash, no process |
| Needs | `CAP_SYS_ADMIN` and Linux 5.9 | read access to everything in the `path` |

Use `fanotify` to see short-lived changes, and list each important subdirectory as its own `path`. Use `periodic` to monitor a whole directory tree. When fanotify cannot be used, or cannot watch one of the paths, node-agent logs a warning and uses `periodic` for all paths.

### 2. Directory Monitoring

Configure which directories to monitor and what events to track:

```json
{
  "fim": {
    "directories": [
      {
        "path": "/etc",
        "onCreate": true,
        "onChange": true,
        "onRemove": true,
        "onRename": true,
        "onChmod": true,
        "onMove": true
      },
      {
        "path": "/var/log",
        "onCreate": true,
        "onChange": true,
        "onRemove": true,
        "onRename": true,
        "onChmod": false,
        "onMove": true
      }
    ]
  }
}
```

#### Directory Configuration Options

- **`path`** (string): The directory path to monitor (relative to host root)
- **`onCreate`** (boolean): Monitor file creation events
- **`onChange`** (boolean): Monitor file modification events
- **`onRemove`** (boolean): Monitor file deletion events
- **`onRename`** (boolean): Monitor file rename events
- **`onChmod`** (boolean): Monitor file permission/attribute change events
- **`onMove`** (boolean): Monitor file move events

#### Events of the two backends

An option that is not `true` drops the events of its type. `fanotify` has no `rename` event: `onRename` and `onMove` do the same there, and both give `move`. Set both, because a file that is moved into a directory or over another file can give no other event.

| Change | `fanotify` | `periodic` |
|--------|------------|------------|
| File created | create, and change if it is written | create |
| File written | change | change |
| New permissions, owner or group of a file | chmod | chmod |
| File written, and new permissions, owner or group | change and chmod | change and chmod |
| New modification time only (`touch`) | chmod | change |
| File removed | remove | remove |
| File renamed in the same directory | move, for the old and the new name | rename, for the new name |
| File moved to a subdirectory of the same `path` | move, for the old name | move, for the new name |
| File moved from one `path` to another | move, for the old and the new name | remove and create |
| File moved in from, or out to, a directory that is not monitored | move | create or remove |
| File renamed over an existing file | move, for both names | remove for the old name, change for the other |
| Directory created, removed, renamed or moved, or its permissions, owner or group changed | no event | create, remove, rename, move or chmod. The entries of the directory get their own events |
| Directory replaced by a file | create | change, and chmod if the permissions differ |
| Any of these in a subdirectory of the `path` | no event | as above |

With `periodic`, a renamed or moved file also gives a chmod if its permissions or owner changed. If its size changed, or its modification time by more than 1 second, it is a remove and a create.

With `periodic`, a hard link that is created or removed also gives a chmod for the other names of the file. A change of only the extended attributes gives a change.

#### Limits of the fanotify backend

- **Only files directly in the `path`**: changes in subdirectories, and changes of the subdirectories themselves, give no event.
- **Paths are opened at the start**: a `path` that does not exist then is skipped with a warning, also if it is created later. If a `path` is renamed or replaced, node-agent keeps watching the old directory and not the new one. Both last until node-agent restarts.
- **Changes in quick succession**: the kernel can join events of the same file, and only one type of a joined event is reported: the first of create, change, remove, move and chmod. For example, a file that is written and removed at once can give no remove, and a chmod directly after a write can be missing.
- **Process name and arguments**: they are read after the event, so they are empty if the process has already exited.
- **Other ways to the file**: a file that is changed through `mmap`, or through a hard link in another directory, gives no event.
- **Too many events**: when the queue of the kernel is full (`fs.fanotify.max_queued_events`), it drops events, and node-agent logs a warning.
- **Repeated events**: a second event with the same path and type within `dedupTimeWindow` (5 minutes) is dropped, if `dedupEnabled` is not `false`. This includes a file that is removed and created again.

#### Limits of the periodic backend

- **Between two scans**: only the difference between the two scans counts. A file that is created and removed between them gives no event, and several writes to one file give one event.
- **Before the first scan**: the first scan after a start is only the starting point. Changes from the time when node-agent did not run are not reported.
- **Same metadata**: the backend does not compare the content of a file, only its type, size, modification time, status change time, permissions, owner, group, number of hard links, inode and device. New content of the same size in the same file gives a chmod and no change if the old modification time is set again and the permissions, owner, group or number of hard links are also different.
- **Not scanned by default**: files and directories with a name that starts with `.` (`includeHidden`), symlinks, also if the `path` itself is one (`followSymlinks`), files over 100 MiB (`maxFileSize`) and entries more than 10 levels below the `path` (`maxScanDepth`). Names that match `excludePatterns` are left out too, there are none by default. The options are in `fim.periodicConfig`.
- **Not readable**: if a part of a `path` cannot be read at the start, node-agent stops. Later, that part keeps its last known state and a warning is logged. Its changes are reported when it can be read again.
- **Too many entries**: if a `path` reaches `maxSnapshotNodes` (100000) at the start, node-agent stops. Later, an error is logged and the scan is not used. The next good scan is compared with the last good one.
- **Repeated writes**: a second change event of the same file within `dedupTimeWindow` (5 minutes) is dropped, if `dedupEnabled` is not `false`. All other changes are reported each time, also a change event where only the status change time is new.

### 3. Batch Configuration

Configure how events are batched for processing:

```json
{
  "fim": {
    "batchConfig": {
      "maxBatchSize": 1000,
      "batchTimeout": "1m"
    }
  }
}
```

#### Batch Configuration Options

- **`maxBatchSize`** (integer): Maximum number of events in a batch (default: 1000)
- **`batchTimeout`** (duration): Maximum time to wait before sending a batch (default: "1m")

### 4. Deduplication Configuration

Configure event deduplication to reduce noise:

```json
{
  "fim": {
    "dedupConfig": {
      "dedupEnabled": true,
      "dedupTimeWindow": "5m",
      "maxCacheSize": 1000
    }
  }
}
```

#### Deduplication Configuration Options

- **`dedupEnabled`** (boolean): Enable/disable deduplication (default: true)
- **`dedupTimeWindow`** (duration): Time window for deduplication (default: "5m")
- **`maxCacheSize`** (integer): Maximum number of events to cache (default: 1000)

### 5. Exporters Configuration

Configure which exporters to use for FIM events:

```json
{
  "fim": {
    "exporters": {
      "stdoutExporter": true,
      "syslogExporterURL": "syslog:514",
      "alertManagerExporterUrls": ["http://alertmanager:9093"],
      "httpExporterConfig": {
        "url": "http://synchronizer:8089/apis/v1/kubescape.io/fim"
      }
    }
  }
}
```

#### Exporter Configuration Options

- **`stdoutExporter`** (boolean): Enable stdout exporter for debugging
- **`syslogExporterURL`** (string): Syslog server for FIM events, as `udp://host:port` or `tcp://host:port`. Without a scheme, `SYSLOG_PROTOCOL` selects the protocol. With `SYSLOG_PROTOCOL` set to `unix` or `unixgram`, the value is the path of a socket and no scheme is read. The host must resolve when node-agent starts
- **`alertManagerExporterUrls`** (array): Array of AlertManager URLs
- **`httpExporterConfig`** (object): HTTP exporter configuration

## Complete Configuration Example

Here's a complete example configuration:

```json
{
  "applicationProfileServiceEnabled": true,
  "malwareDetectionEnabled": true,
  "fullPathTracingEnabled": true,
  "networkServiceEnabled": true,
  "exporters": {
    "syslogExporterURL": "syslog.kubescape.svc.cluster.local:514",
    "stdoutExporter": false,
    "alertManagerExporterUrls": [
      "http://alertmanager.kubescape.svc.cluster.local:9093",
      "http://alertmanager.kubescape.svc.cluster.local:9095"
    ],
    "httpExporterConfig": {
      "url": "http://synchronizer.kubescape.svc.cluster.local:8089/apis/v1/kubescape.io"
    }
  },
  "fimEnabled": true,
  "fim": {
    "directories": [
      {
        "path": "/etc",
        "onCreate": true,
        "onChange": true,
        "onRemove": true,
        "onRename": true,
        "onChmod": true,
        "onMove": true
      },
      {
        "path": "/var/log",
        "onCreate": true,
        "onChange": true,
        "onRemove": true,
        "onRename": true,
        "onChmod": false,
        "onMove": true
      },
      {
        "path": "/tmp",
        "onCreate": true,
        "onChange": false,
        "onRemove": true,
        "onRename": true,
        "onChmod": false,
        "onMove": true
      }
    ],
    "batchConfig": {
      "maxBatchSize": 1000,
      "batchTimeout": "1m"
    },
    "dedupConfig": {
      "dedupEnabled": true,
      "dedupTimeWindow": "5m",
      "maxCacheSize": 1000
    },
    "exporters": {
      "stdoutExporter": true,
      "syslogExporterURL": "syslog.kubescape.svc.cluster.local:514",
      "alertManagerExporterUrls": ["http://alertmanager.kubescape.svc.cluster.local:9093"],
      "httpExporterConfig": {
        "url": "http://synchronizer.kubescape.svc.cluster.local:8089/apis/v1/kubescape.io/fim"
      }
    }
  }
}
```

## Best Practices

### 1. Directory Selection

- **Critical System Directories**: Monitor `/etc`, `/usr/bin`, `/usr/sbin` for system integrity
- **Log Directories**: Monitor `/var/log` for log tampering detection
- **Application Directories**: Monitor application-specific directories
- **Avoid High-Volume Directories**: Be cautious with `/tmp`, `/var/cache`, etc.

### 2. Event Type Selection

- **Create/Remove**: Essential for detecting unauthorized file operations
- **Change**: Important for detecting file modifications
- **Rename/Move**: Useful for detecting file hiding or relocation
- **Chmod**: Important for detecting permission changes

### 3. Performance Optimization

- **Batch Size**: Adjust based on event volume (500-2000 events)
- **Batch Timeout**: Balance between latency and efficiency (30s-2m)
- **Deduplication**: Enable to reduce noise from rapid file operations
- **Cache Size**: Adjust based on memory constraints and event patterns

### 4. Monitoring Strategy

- **Start Conservative**: Begin with critical directories and essential event types
- **Monitor Logs**: Watch for FIM-related errors or performance issues
- **Gradual Expansion**: Add more directories and event types as needed
- **Regular Review**: Periodically review and adjust configuration

## Troubleshooting

### Common Issues

1. **High CPU Usage**
   - Reduce batch size
   - Enable deduplication
   - Limit monitored directories
   - Use more specific event types

2. **Memory Issues**
   - Reduce deduplication cache size
   - Decrease batch size
   - Monitor fewer directories

3. **Missing Events**
   - Check if fanotify is available (requires CAP_SYS_ADMIN)
   - Verify directory paths exist
   - Check exporter configuration

4. **Too Many Events**
   - Enable deduplication
   - Increase deduplication time window
   - Be more selective with event types
   - Filter out noisy directories

### Debugging

Enable debug logging to troubleshoot issues:

```bash
# Set log level to debug
export KS_LOGGER_LEVEL=debug

# Run node-agent with debug output
./node-agent
```

### Performance Monitoring

Monitor FIM performance metrics:

- Event processing rate
- Batch processing times
- Memory usage
- CPU usage
- Deduplication effectiveness

## Security Considerations

1. **Privilege Requirements**: Fanotify requires CAP_SYS_ADMIN capability
2. **Data Sensitivity**: FIM events may contain sensitive file path information
3. **Export Security**: Ensure exporters use secure connections (HTTPS, TLS)
4. **Access Control**: Limit access to FIM configuration and logs
5. **Audit Logging**: Maintain audit logs of FIM configuration changes

## Integration with Other Systems

### AlertManager Integration

FIM events can be sent to AlertManager for alerting:

```json
{
  "fim": {
    "exporters": {
      "alertManagerExporterUrls": ["http://alertmanager:9093"]
    }
  }
}
```

### HTTP Exporter Integration

Send FIM events to external systems via HTTP:

```json
{
  "fim": {
    "exporters": {
      "httpExporterConfig": {
        "url": "https://your-security-platform.com/api/fim-events",
        "headers": [
          {"key": "Authorization", "value": "Bearer your-token"}
        ]
      }
    }
  }
}
```

### Syslog Integration

Send FIM events to syslog for centralized logging:

```json
{
  "fim": {
    "exporters": {
      "syslogExporterURL": "syslog-server:514"
    }
  }
}
```

## Migration from Previous Versions

If upgrading from a version without FIM support:

1. Set `fimEnabled` to `true` and add the `fim` section to your configuration
2. Start with conservative settings
3. Monitor performance and adjust as needed
4. Gradually expand monitoring scope

## Support

For issues or questions about FIM configuration:

1. Check the troubleshooting section above
2. Review the logs for error messages
3. Verify configuration syntax
4. Test with minimal configuration first
5. Contact support with detailed error information
