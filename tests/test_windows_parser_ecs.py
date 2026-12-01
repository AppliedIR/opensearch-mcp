"""The Windows text and CSV parsers write ECS copies beside their raw fields.

Each row ingests one small file shaped like the tool's own output (the
column headers are the tool's) and checks one ECS field on the record the
parser sends. The raw fields stay; the copies are added after the record id,
so ids don't change. A last test checks that every ECS field a row expects is
declared in the index template that governs that record's index.
"""

from __future__ import annotations

import fnmatch
import json
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from opensearch_mcp import parse_plaso

MAPPINGS = Path(__file__).resolve().parents[1] / "src" / "opensearch_mcp" / "mappings"


def _sent(module: str, run) -> list[dict]:
    """The records `run()` sends through `module`'s flush_bulk."""
    sent: list[dict] = []

    def capture(client, actions, **kw):
        sent.extend(a["_source"] for a in actions)
        return len(actions), 0

    with patch(f"{module}.flush_bulk", side_effect=capture):
        run()
    return sent


# --- W3C: IIS, HTTPERR, Windows Firewall --------------------------------------

IIS = (
    "#Software: Microsoft Internet Information Services 10.0\n"
    "#Version: 1.0\n"
    "#Date: 2023-01-25 14:30:00\n"
    "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip "
    "cs-version cs(User-Agent) cs(Referer) cs-host sc-status sc-substatus sc-win32-status "
    "sc-bytes cs-bytes time-taken\n"
    "2023-01-25 14:30:00 10.0.0.5 POST /owa/auth.owa a=1 443 CONTOSO\\jdoe 198.51.100.23 "
    "HTTP/1.1 Mozilla/5.0+(Windows+NT+10.0) https://mail.contoso.com/ mail.contoso.com "
    "302 0 0 512 1024 15\n"
)
HTTPERR = (
    "#Software: Microsoft HTTP API 2.0\n"
    "#Version: 1.0\n"
    "#Date: 2023-01-25 14:35:00\n"
    "#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid "
    "sc-status s-siteid s-reason s-queuename\n"
    "2023-01-25 14:35:00 198.51.100.23 50123 10.0.0.5 80 HTTP/1.1 GET /bad%20path - "
    "400 - BadRequest -\n"
)
FIREWALL = (
    "#Version: 1.5\n"
    "#Software: Microsoft Windows Firewall\n"
    "#Time Format: Local\n"
    "#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags "
    "tcpsyn tcpack tcpwin icmptype icmpcode info path pid\n"
    "2023-01-25 14:40:00 DROP TCP 198.51.100.23 10.0.0.5 50124 3389 52 S 1234 0 64240 "
    "- - - RECEIVE 4\n"
    "2023-01-25 14:40:01 ALLOW UDP 10.0.0.5 10.0.0.1 53001 53 0 - - - - - - - SEND 1234\n"
)


def _w3c(tmp_path, text, method, utc=True):
    from opensearch_mcp import parse_w3c

    log = tmp_path / "u_ex230125.log"
    log.write_text(text)
    return _sent(
        "opensearch_mcp.parse_w3c",
        lambda: parse_w3c.parse_w3c_log(
            log,
            MagicMock(),
            f"case-c1-{method.split('-')[0]}-h",
            "H1",
            timestamp_is_utc=utc,
            system_timezone=None if utc else "UTC",
            parse_method=method,
        ),
    )


def iis(tmp_path):
    return _w3c(tmp_path, IIS, "iis-w3c")


def httperr(tmp_path):
    return _w3c(tmp_path, HTTPERR, "httperr-w3c")


def firewall(tmp_path):
    return _w3c(tmp_path, FIREWALL, "firewall-w3c", utc=False)


# --- Defender MPLog / MPDetection ---------------------------------------------

MPLOG = (
    "2023-01-25T14:30:00.123Z DETECTION Behavior:Win32/CobaltStrike.E!sms "
    "behavior:process: C:\\Users\\jdoe\\AppData\\Local\\Temp\\b.exe, pid:4321\n"
    "2023-01-25T14:31:00.000Z Adding exclusion: C:\\Temp\\tools\n"
    "2023-01-25T14:32:00.000Z Removing exclusion: C:\\Temp\\tools\n"
)


def defender(tmp_path):
    from opensearch_mcp import parse_defender

    d = tmp_path / "Support"
    d.mkdir()
    (d / "MPLog-20230125-143000.log").write_text(MPLOG, encoding="utf-16")
    return _sent(
        "opensearch_mcp.parse_defender",
        lambda: parse_defender.parse_mplog(d, MagicMock(), "case-c1-defender-h", "H1"),
    )


# --- PowerShell transcripts ---------------------------------------------------

HOST_APP = (
    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -Command "
    "\"Get-Process | Out-File 'C:\\a b.txt'\""
)
TRANSCRIPT = (
    "**********************\n"
    "Windows PowerShell transcript start\n"
    "Start time: 20230125143000\n"
    "Username: CONTOSO\\jdoe\n"
    "RunAs User: CONTOSO\\jdoe\n"
    "Configuration Name: \n"
    "Machine: HOST1 (Microsoft Windows NT 10.0.19045.0)\n"
    f"Host Application: {HOST_APP}\n"
    "Process ID: 4321\n"
    "PSVersion: 5.1.19041.2364\n"
    "**********************\n"
    "PS>Get-Process\n"
    "**********************\n"
    "Windows PowerShell transcript end\n"
    "End time: 20230125143005\n"
    "**********************\n"
)


def transcripts(tmp_path):
    from opensearch_mcp import parse_transcripts

    d = tmp_path / "vol" / "Users" / "jdoe" / "Documents" / "20230125"
    d.mkdir(parents=True)
    (d / "PowerShell_transcript.HOST1.abc.20230125143000.txt").write_text(TRANSCRIPT)
    return _sent(
        "opensearch_mcp.parse_transcripts",
        lambda: parse_transcripts.ingest_transcripts(
            tmp_path / "vol", MagicMock(), "case-c1-transcripts-h", "H1", system_timezone="UTC"
        ),
    )


# --- OpenSSH ------------------------------------------------------------------

SSHD = (
    "2023-01-25 14:30:00 sshd[812]: Accepted password for jdoe from 198.51.100.23 "
    "port 50123 ssh2\n"
    "2023-01-25 14:30:09 sshd[812]: Failed password for invalid user admin from "
    "198.51.100.24 port 50200 ssh2\n"
)


def ssh(tmp_path):
    from opensearch_mcp import parse_ssh

    d = tmp_path / "logs"
    d.mkdir()
    (d / "sshd.log").write_text(SSHD)
    return _sent(
        "opensearch_mcp.parse_ssh",
        lambda: parse_ssh.parse_ssh_log(
            d, MagicMock(), "case-c1-ssh-h", "H1", system_timezone="UTC"
        ),
    )


# --- Windows Error Reporting --------------------------------------------------


def _wer(name, sigs):
    lines = ["Version=1", f"EventType={name}", "EventTime=133190000000000000"]
    for i, (n, v) in enumerate(sigs):
        lines += [f"Sig[{i}].Name={n}", f"Sig[{i}].Value={v}"]
    return "\r\n".join(lines) + "\r\n"


APPCRASH = _wer(
    "APPCRASH",
    [("Application Name", "notepad.exe"), ("Application Version", "10.0.19041.1"),
     ("Application Timestamp", "5d7b8c1a"), ("Fault Module Name", "ntdll.dll"),
     ("Fault Module Version", "10.0.19041.2364"), ("Fault Module Timestamp", "a1b2c3d4"),
     ("Exception Code", "c0000005"), ("Exception Offset", "000000000009e8a4")],
)  # fmt: skip
# BEX64 crafted to the public problem-signature layout (Exception Offset Sig[6], Exception
# Code Sig[7]; learn.microsoft.com/answers/a/12865545); not observed in a real report
BEX64 = _wer(
    "BEX64",
    [("Application Name", "app.exe"), ("Application Version", "1.0.0.0"),
     ("Application Timestamp", "5d7b8c1a"), ("Fault Module Name", "app.exe"),
     ("Fault Module Version", "1.0.0.0"), ("Fault Module Timestamp", "5d7b8c1a"),
     ("Exception Offset", "0000000000012345"), ("Exception Code", "c0000409"),
     ("Exception Data", "0000000000000007")],
)  # fmt: skip


def wer(tmp_path):
    from opensearch_mcp import parse_wer

    for name, text in (("AppCrash_notepad.exe_1", APPCRASH), ("AppCrash_app.exe_2", BEX64)):
        d = tmp_path / "ReportArchive" / name
        d.mkdir(parents=True)
        (d / "Report.wer").write_text(text, encoding="utf-16")
    return _sent(
        "opensearch_mcp.parse_wer",
        lambda: parse_wer.parse_wer_dir(
            tmp_path / "ReportArchive", MagicMock(), "case-c1-wer-h", "H1"
        ),
    )


# --- Scheduled task XML -------------------------------------------------------


def _task(user, command, arguments=None):
    args = f"<Arguments>{arguments}</Arguments>" if arguments is not None else ""
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        "  <RegistrationInfo><Date>2023-01-25T14:30:00</Date>"
        "<Author>CONTOSO\\jdoe</Author></RegistrationInfo>\n"
        "  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>\n"
        f'  <Principals><Principal id="Author"><UserId>{user}</UserId>'
        "<RunLevel>HighestAvailable</RunLevel></Principal></Principals>\n"
        "  <Settings><Enabled>true</Enabled></Settings>\n"
        f'  <Actions Context="Author"><Exec><Command>{command}</Command>{args}</Exec></Actions>\n'
        "</Task>\n"
    )


UPDATER = "C:\\Program Files\\Updater\\upd.exe"
# a Command written with its own quotes, and two that only carry a stray quote
QUOTED = '"C:\\Program Files\\Sync\\sync.exe"'
LONE_QUOTE = '"C:\\Tools\\lone.exe'
INNER_QUOTE = 'C:\\Tools\\a"b.exe'


def tasks(tmp_path):
    from opensearch_mcp import parse_tasks

    d = tmp_path / "Tasks"
    d.mkdir()
    (d / "Updater").write_text(
        _task("S-1-5-18", UPDATER, '-q "C:\\a b\\c.cfg"'), encoding="utf-16"
    )
    (d / "Cleanup").write_text(_task("CONTOSO\\svc", "C:\\Tools\\clean.exe"), encoding="utf-16")
    (d / "Backup").write_text(
        _task("CONTOSO\\svc", "C:\\Tools\\bk.exe", "-f x.cfg"), encoding="utf-16"
    )
    (d / "Sync").write_text(_task("S-1-5-18", QUOTED, "/s"), encoding="utf-16")
    (d / "Lone").write_text(_task("S-1-5-18", LONE_QUOTE), encoding="utf-16")
    (d / "Inner").write_text(_task("S-1-5-18", INNER_QUOTE), encoding="utf-16")
    return _sent(
        "opensearch_mcp.parse_tasks",
        lambda: parse_tasks.parse_tasks_dir(
            d, MagicMock(), "case-c1-tasks-h", "H1", system_timezone="UTC"
        ),
    )


# --- EZ Tools CSVs (headers are the tools' own) --------------------------------

AMCACHE = (
    "ApplicationName,ProgramId,FileKeyLastWriteTimestamp,SHA1,IsOsComponent,FullPath,Name,"
    "FileExtension,LinkDate,ProductName,Size,Version,ProductVersion,LongPathHash,BinaryType,"
    "IsPeFile,BinFileVersion,BinProductVersion,Usn,Language,Description\n"
    "Unassociated,0006abc,2023-01-25 14:30:00,0123456789abcdef0123456789abcdef01234567,False,"
    "c:\\users\\jdoe\\downloads\\tool.exe,tool.exe,.exe,2022-12-01 10:00:00,,73728,1.0.0.0,"
    "1.0.0.0,tool.exe|abc,pe64_amd64,True,1.0.0.0,1.0.0.0,12345,0,\n"
)
SHIMCACHE = (
    "ControlSet,CacheEntryPosition,Path,LastModifiedTimeUTC,Executed,Duplicate,SourceFile\n"
    "1,0,C:\\Users\\jdoe\\Downloads\\tool.exe,2023-01-25 14:30:00,NA,False,"
    "C:\\Windows\\System32\\config\\SYSTEM\n"
)
# RECmd (Kroll batch): a stand-in header until a real run's line 1 replaces it
RECMD = (
    "HivePath,HiveType,Description,Category,KeyPath,ValueName,ValueType,ValueData,ValueData2,"
    "ValueData3,Comment,Recursive,Deleted,LastWriteTimestamp,PluginDetailFile\n"
    "C:\\Windows\\System32\\config\\SOFTWARE,Software,Run key,Autoruns,"
    "ROOT\\Microsoft\\Windows\\CurrentVersion\\Run,Updater,RegSz,C:\\Tools\\upd.exe,,,,False,"
    "False,2023-01-25 14:30:00,\n"
    "C:\\Windows\\System32\\config\\SOFTWARE,Software,Run key,Autoruns,"
    "Microsoft\\Windows\\CurrentVersion\\RunOnce,Once,RegSz,C:\\Tools\\once.exe,,,,False,"
    "False,2023-01-25 14:31:00,\n"
)
# MFTECmd $MFT: the header is the tool's measured line 1 (MFTECmd on an mkntfs-made $MFT,
# the same on two cluster sizes); the row is crafted
MFT = (
    "EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,"
    "FileName,Extension,FileSize,ReferenceCount,ReparseTarget,IsDirectory,HasAds,IsAds,SI<FN,"
    "uSecZeros,Copied,SiFlags,NameType,Created0x10,Created0x30,LastModified0x10,"
    "LastModified0x30,LastRecordChange0x10,LastRecordChange0x30,LastAccess0x10,LastAccess0x30,"
    "UpdateSequenceNumber,LogfileSequenceNumber,SecurityId,ObjectIdFileDroid,LoggedUtilStream,"
    "ZoneIdContents,SourceFile,ResidentDataBase64,ResidentDataHex,ResidentDataASCII\n"
    "105432,3,True,5822,2,.\\Users\\jdoe\\Downloads,tool.exe,.exe,73728,1,,False,False,False,"
    "False,False,False,Archive,DosWindows,2023-01-25 14:30:00.1234567,2023-01-25 14:30:00.1234567,"
    "2023-01-25 14:31:00.1234567,2023-01-25 14:30:00.1234567,2023-01-25 14:32:00.1234567,"
    "2023-01-25 14:30:00.1234567,2023-01-25 14:33:00.1234567,2023-01-25 14:30:00.1234567,"
    "123456789,0,1234,,,,C:\\$MFT,,,\n"
)
PECMD = (
    "SourceFilename,SourceCreated,SourceModified,SourceAccessed,ExecutableName,Hash,Size,"
    "Version,RunCount,LastRun,PreviousRun0,PreviousRun1,PreviousRun2,PreviousRun3,PreviousRun4,"
    "PreviousRun5,PreviousRun6,Volume0Name,Volume0Serial,Volume0Created,Volume1Name,"
    "Volume1Serial,Volume1Created,Directories,FilesLoaded,ParsingError\n"
    "C:\\Windows\\Prefetch\\TOOL.EXE-1A2B3C4D.pf,2023-01-25 14:30:10,2023-01-25 14:30:10,"
    "2023-01-25 14:30:10,TOOL.EXE,1A2B3C4D,12345,Windows 10 or Windows 11,1,2023-01-25 14:30:00,"
    ",,,,,,,\\VOLUME{01d9abc}, 1234ABCD,2022-01-01 00:00:00,,,,\\VOLUME{01d9abc}\\USERS,"
    "\\VOLUME{01d9abc}\\USERS\\JDOE\\DOWNLOADS\\TOOL.EXE,False\n"
)
SRUMECMD = (
    "Id,Timestamp,ExeInfo,ExeInfoDescription,ExeTimestamp,SidType,Sid,UserName,UserId,AppId,"
    "BytesReceived,BytesSent,InterfaceLuid,InterfaceType,L2ProfileFlags,L2ProfileId,ProfileName\n"
    "4242,2023-01-25 14:30:00,\\device\\harddiskvolume3\\users\\jdoe\\downloads\\tool.exe,,,"
    "LocalUser,S-1-5-21-1111111111-2222222222-3333333333-1001,jdoe,7,9,1024,2048,"
    "1689399632855040,IF_TYPE_IEEE80211,0,1,lab-wifi\n"
)
WXTCMD = (
    "Id,ActivityTypeOrg,ActivityType,Executable,DisplayText,ContentInfo,Payload,ClipboardPayload,"
    "StartTime,EndTime,Duration,LastModifiedTime,LastModifiedOnClient,"
    "OriginalLastModifiedOnClient,ExpirationTime,CreatedInCloud,IsLocalOnly,ETag,PackageIdHash,"
    "PlatformDeviceId,DevicePlatform,TimeZone\n"
    "a1b2c3d4-0000-0000-0000-000000000001,5,ExecuteOpen,Microsoft.Windows.Explorer,Explorer,,,,"
    "2023-01-25 14:30:00,2023-01-25 14:35:00,00:05:00,2023-01-25 14:35:00,2023-01-25 14:35:00,"
    "2023-01-25 14:35:00,2023-02-24 14:35:00,,True,1,abc=,dev1,Windows,Europe/London\n"
)


def _csv(tmp_path, name, text, method, suffix):
    from opensearch_mcp import parse_csv

    path = tmp_path / f"{name}.csv"
    path.write_text(text)
    return _sent(
        "opensearch_mcp.parse_csv",
        lambda: parse_csv.ingest_csv(
            path, MagicMock(), f"case-c1-{suffix}-h", "H1", source_file=str(path),
            parse_method=method,
        ),
    )  # fmt: skip


def amcache(tmp_path):
    return _csv(tmp_path, "Amcache_UnassociatedFileEntries", AMCACHE, "amcache", "amcache")


# AmcacheParser's non-file tables (headers from its own CSV writers: ProgramsEntryNewWriter,
# DriverBinaryWriter); a program's Name is not a file name
PROGRAMS_HEADER = (
    "ProgramId,KeyLastWriteTimestamp,Name,Version,Publisher,InstallDateArpLastModified,"
    "InstallDate,InstallDateMsi,OSVersionAtInstallTime,InstallDateFromLinkFile,BundleManifestPath,"
    "HiddenArp,InboxModernApp,Language,ManifestPath,MsiPackageCode,MsiProductCode,PackageFullName,"
    "ProgramInstanceId,RegistryKeyPath,RootDirPath,Type,Source,StoreAppType,UninstallString,"
    "Manufacturer,KeyName,UserSid,MsiInstallDate"
)
DRIVERS_HEADER = (
    "KeyName,KeyLastWriteTimestamp,DriverTimeStamp,DriverLastWriteTime,DriverName,DriverInBox,"
    "DriverIsKernelMode,DriverSigned,DriverCheckSum,DriverCompany,DriverId,"
    "DriverPackageStrongName,DriverType,DriverVersion,ImageSize,Inf,Product,ProductVersion,"
    "Service,WdfVersion"
)


def _table(header, values):
    names = header.split(",")
    assert set(values) <= set(names)
    return header + "\n" + ",".join(values.get(n, "") for n in names) + "\n"


AMCACHE_PROGRAMS = _table(
    PROGRAMS_HEADER,
    {"ProgramId": "0000abc", "KeyLastWriteTimestamp": "2023-01-25 14:30:00",
     "Name": "tool.exe", "Version": "1.0.0.0", "Publisher": "Contoso",
     "RootDirPath": "C:\\Program Files\\Tool", "KeyName": "0000abc"},
)  # fmt: skip
AMCACHE_DRIVERS = _table(
    DRIVERS_HEADER,
    {"KeyName": "c:\\windows\\system32\\drivers\\tool.sys",
     "KeyLastWriteTimestamp": "2023-01-25 14:30:00", "DriverName": "tool.sys",
     "DriverVersion": "1.0.0.0", "ImageSize": "40960"},
)  # fmt: skip


def amcache_programs(tmp_path):
    return _csv(tmp_path, "Amcache_ProgramEntries", AMCACHE_PROGRAMS, "amcache", "amcache")


def amcache_drivers(tmp_path):
    return _csv(tmp_path, "Amcache_DriverBinaries", AMCACHE_DRIVERS, "amcache", "amcache")


def shimcache(tmp_path):
    return _csv(
        tmp_path, "Windows10C_11_SYSTEM_AppCompatCache", SHIMCACHE, "shimcache", "shimcache"
    )


def registry(tmp_path):
    return _csv(tmp_path, "RECmd_Batch_Kroll_Batch_Output", RECMD, "registry", "registry")


def mft(tmp_path):
    return _csv(tmp_path, "MFTECmd_$MFT_Output", MFT, "mft", "mft")


def prefetch_ez(tmp_path):
    return _csv(tmp_path, "PECmd_Output", PECMD, "PECmd", "prefetch")


def srum_ez(tmp_path):
    return _csv(tmp_path, "SrumECmd_NetworkUsages_Output", SRUMECMD, "SrumECmd", "srum")


def timeline_wxt(tmp_path):
    return _csv(tmp_path, "WxTCmd_Activity", WXTCMD, "WxTCmd", "timeline")


def timeline_scan(tmp_path):
    return _csv(tmp_path, "WxTCmd_Activity", WXTCMD, "timeline", "timeline")


# LECmd, RBCmd and MFTECmd $J: the headers are the tools' measured line 1 (LECmd on a
# public sample .lnk, RBCmd on crafted $I version 1 and 2 files, MFTECmd on crafted
# USN_RECORD_V2 records). JLECmd: a stand-in header (the mapped columns and their
# neighbours) until a real run's line 1 replaces it. The rows are crafted; each CSV has a
# row with the key column and a row without it.
LECMD_HEADER = (
    "SourceFile,SourceCreated,SourceModified,SourceAccessed,TargetCreated,TargetModified,"
    "TargetAccessed,FileSize,RelativePath,WorkingDirectory,FileAttributes,HeaderFlags,"
    "DriveType,VolumeSerialNumber,VolumeLabel,LocalPath,NetworkPath,CommonPath,Arguments,"
    "TargetIDAbsolutePath,TargetMFTEntryNumber,TargetMFTSequenceNumber,MachineID,"
    "MachineMACAddress,MACVendor,TrackerCreatedOn,ExtraBlocksPresent"
)
JLECMD_HEADER = (
    "SourceFile,SourceCreated,SourceModified,SourceAccessed,AppId,AppIdDescription,EntryNumber,"
    "Path,Pinned,CreationTime,LastModified,Hostname,MacAddress,TargetCreated,TargetModified,"
    "TargetAccessed,FileSize,RelativePath,WorkingDirectory,FileAttributes,LocalPath,CommonPath,"
    "TargetIDAbsolutePath,Arguments"
)
RBCMD_HEADER = "SourceName,FileType,FileName,FileSize,DeletedOn"
USN_HEADER = (
    "Name,Extension,EntryNumber,SequenceNumber,ParentEntryNumber,ParentSequenceNumber,"
    "ParentPath,UpdateSequenceNumber,UpdateTimestamp,UpdateReasons,FileAttributes,"
    "OffsetToData,SourceFile"
)
TOOL = "C:\\Users\\jdoe\\Downloads\\tool.exe"
TIMES = {"TargetCreated": "2023-01-25 14:30:00", "TargetModified": "2023-01-25 14:31:00",
         "TargetAccessed": "2023-01-25 14:32:00"}  # fmt: skip


def _tables(header, *rows):
    return header + "\n" + "".join(_table(header, r).split("\n", 1)[1] for r in rows)


LECMD = _tables(
    LECMD_HEADER,
    {"SourceFile": "C:\\Users\\jdoe\\Desktop\\tool.lnk", **TIMES, "FileSize": "73728",
     "LocalPath": TOOL},
    {"SourceFile": "C:\\Users\\jdoe\\Desktop\\plan.lnk", **TIMES, "FileSize": "2048",
     "NetworkPath": "\\\\FS01\\share", "CommonPath": "docs\\plan.docx"},
)  # fmt: skip
JLECMD = _tables(
    JLECMD_HEADER,
    {"SourceFile": "C:\\Users\\jdoe\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\"
     "AutomaticDestinations\\5f7b5f1e01b83767.automaticDestinations-ms", "EntryNumber": "1",
     "Path": TOOL, **TIMES, "FileSize": "73728", "LocalPath": TOOL},
    {"SourceFile": "C:\\Users\\jdoe\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\"
     "AutomaticDestinations\\5f7b5f1e01b83767.automaticDestinations-ms", "EntryNumber": "2",
     "Path": "knownfolder:{374DE290-123F-4565-9164-39C4925E467B}", **TIMES, "FileSize": "0",
     "TargetIDAbsolutePath": "Downloads"},
)  # fmt: skip
RBCMD = _tables(
    RBCMD_HEADER,
    {"SourceName": "C:\\$Recycle.Bin\\S-1-5-21-1-2-3-1001\\$IABC123.exe", "FileType": "$I",
     "FileName": TOOL, "FileSize": "73728", "DeletedOn": "2023-01-25 14:40:00"},
    {"SourceName": "C:\\$Recycle.Bin\\S-1-5-21-1-2-3-1001\\$IDEF456", "FileType": "$I",
     "FileSize": "4096", "DeletedOn": "2023-01-25 14:41:00"},
)  # fmt: skip
USN = _tables(
    USN_HEADER,
    {"Name": "tool.exe", "Extension": ".exe", "EntryNumber": "105432", "SequenceNumber": "3",
     "ParentEntryNumber": "5822", "ParentSequenceNumber": "2",
     "UpdateSequenceNumber": "123456789", "UpdateTimestamp": "2023-01-25 14:30:00.1234567",
     "UpdateReasons": "FileCreate", "FileAttributes": "Archive", "OffsetToData": "4096",
     "SourceFile": "C:\\$Extend\\$J"},
    {"Extension": ".tmp", "EntryNumber": "105433", "SequenceNumber": "1",
     "ParentEntryNumber": "5822", "ParentSequenceNumber": "2",
     "UpdateSequenceNumber": "123456790", "UpdateTimestamp": "2023-01-25 14:30:01.1234567",
     "UpdateReasons": "FileDelete|Close", "FileAttributes": "Archive", "OffsetToData": "4160",
     "SourceFile": "C:\\$Extend\\$J"},
)  # fmt: skip


def lnk_ez(tmp_path):
    return _csv(tmp_path, "20230125143000_LECmd_Output", LECMD, "lnk", "lnk")


def jumplists_ez(tmp_path):
    return _csv(tmp_path, "20230125143000_AutomaticDestinations", JLECMD, "jumplists", "jumplists")


def recyclebin_ez(tmp_path):
    return _csv(tmp_path, "20230125143000_RBCmd_Output", RBCMD, "recyclebin", "recyclebin")


def usn_ez(tmp_path):
    return _csv(tmp_path, "20230125143000_MFTECmd_$J_Output", USN, "usn", "usn")


# --- Plaso: the prefetch and SRUM fallbacks, and the whole-volume route --------

PLASO_PREFETCH = {
    "data_type": "windows:prefetch:execution", "executable": "TOOL.EXE",
    "path_hints": ["\\USERS\\JDOE\\DOWNLOADS\\TOOL.EXE"], "prefetch_hash": 439041101,
    "run_count": 1, "timestamp": 1674657000000000, "timestamp_desc": "Last Time Executed",
}  # fmt: skip
PLASO_SRUM = {
    "data_type": "windows:srum:network_usage", "application": "tool.exe",
    "user_identifier": "S-1-5-21-1111111111-2222222222-3333333333-1001", "identifier": 4242,
    "bytes_received": 1024, "bytes_sent": 2048, "timestamp": 1674657000000000,
    "timestamp_desc": "Sample Time",
}  # fmt: skip


def _plaso_out(record):
    def run(parser, input_path, tmpdir):
        out = Path(tmpdir) / "out.jsonl"
        path = str(Path(input_path).resolve())
        out.write_text(
            json.dumps({**record, "filename": path, "display_name": f"OS:{path}"}) + "\n"
        )
        return out

    return run


@contextmanager
def _no_step(*a, **k):
    yield "aid-1"


def _fallback(tmp_path, record, fn, suffix):
    src = tmp_path / "in"
    src.mkdir()
    with (
        patch.object(parse_plaso, "_run_plaso", side_effect=_plaso_out(record)),
        patch("opensearch_mcp.ops.step", _no_step),
    ):
        return _sent(
            "opensearch_mcp.parse_plaso",
            lambda: getattr(parse_plaso, fn)(src, MagicMock(), f"case-c1-{suffix}-h", "H1"),
        )


def prefetch_plaso(tmp_path):
    return _fallback(tmp_path, PLASO_PREFETCH, "parse_prefetch", "prefetch")


def srum_plaso(tmp_path):
    return _fallback(tmp_path, PLASO_SRUM, "parse_srum", "srum")


def _volume(tmp_path, record):
    """`_ingest_jsonl` as the whole-volume Plaso run calls it (a mounted volume)."""
    root = tmp_path / "vol"
    root.mkdir()
    jsonl = _plaso_out(record)("", root, tmp_path)
    return _sent(
        "opensearch_mcp.parse_plaso",
        lambda: parse_plaso._ingest_jsonl(
            jsonl, MagicMock(), "case-c1-plaso-h", "H1", ingest_audit_id="aid-1",
            volume_root=root,
        ),
    )  # fmt: skip


def prefetch_volume(tmp_path):
    return _volume(tmp_path, PLASO_PREFETCH)


def srum_volume(tmp_path):
    return _volume(tmp_path, PLASO_SRUM)


# --- the rows -------------------------------------------------------------------

ARGS = [
    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "-NoProfile",
    "-Command",
    "Get-Process | Out-File 'C:\\a b.txt'",
]
SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"


def _any(docs):
    return docs[0]


def _where(key, value):
    return lambda docs: next(d for d in docs if d.get(key) == value)


# (route, index, record chooser, ECS field, expected value)
ROWS = [
    (iis, "case-c1-iis-h", _any, "http.request.method", "POST"),
    (iis, "case-c1-iis-h", _any, "url.path", "/owa/auth.owa"),
    (iis, "case-c1-iis-h", _any, "url.query", "a=1"),
    (iis, "case-c1-iis-h", _any, "url.domain", "mail.contoso.com"),
    (iis, "case-c1-iis-h", _any, "destination.port", 443),
    (iis, "case-c1-iis-h", _any, "user.name", "jdoe"),
    (iis, "case-c1-iis-h", _any, "user.domain", "CONTOSO"),
    (iis, "case-c1-iis-h", _any, "user_agent.original", "Mozilla/5.0+(Windows+NT+10.0)"),
    (iis, "case-c1-iis-h", _any, "http.request.referrer", "https://mail.contoso.com/"),
    (iis, "case-c1-iis-h", _any, "http.version", "1.1"),
    (iis, "case-c1-iis-h", _any, "http.response.status_code", 302),
    (iis, "case-c1-iis-h", _any, "http.response.bytes", 512),
    (iis, "case-c1-iis-h", _any, "http.request.bytes", 1024),
    (iis, "case-c1-iis-h", _any, "event.duration", 15_000_000),
    (iis, "case-c1-iis-h", _any, "event.category", ["web"]),
    (iis, "case-c1-iis-h", _any, "event.type", ["access"]),
    (httperr, "case-c1-httperr-h", _any, "source.port", 50123),
    (httperr, "case-c1-httperr-h", _any, "destination.port", 80),
    (httperr, "case-c1-httperr-h", _any, "http.request.method", "GET"),
    (httperr, "case-c1-httperr-h", _any, "url.original", "/bad%20path"),
    (httperr, "case-c1-httperr-h", _any, "http.version", "1.1"),
    (httperr, "case-c1-httperr-h", _any, "http.response.status_code", 400),
    (httperr, "case-c1-httperr-h", _any, "error.code", "BadRequest"),
    (httperr, "case-c1-httperr-h", _any, "event.category", ["web"]),
    (httperr, "case-c1-httperr-h", _any, "event.type", ["error"]),
    (firewall, "case-c1-firewall-h", _where("action", "DROP"), "event.action", "drop"),
    (firewall, "case-c1-firewall-h", _where("action", "ALLOW"), "event.action", "allow"),
    (firewall, "case-c1-firewall-h", _where("action", "DROP"), "event.type", ["denied"]),
    (firewall, "case-c1-firewall-h", _where("action", "ALLOW"), "event.type", ["allowed"]),
    (firewall, "case-c1-firewall-h", _any, "event.category", ["network"]),
    (firewall, "case-c1-firewall-h", _where("action", "DROP"), "network.transport", "tcp"),
    (firewall, "case-c1-firewall-h", _where("action", "ALLOW"), "network.transport", "udp"),
    (firewall, "case-c1-firewall-h", _where("action", "DROP"), "network.direction", "ingress"),
    (firewall, "case-c1-firewall-h", _where("action", "ALLOW"), "network.direction", "egress"),
    (firewall, "case-c1-firewall-h", _where("action", "DROP"), "source.port", 50124),
    (firewall, "case-c1-firewall-h", _where("action", "DROP"), "destination.port", 3389),
    (firewall, "case-c1-firewall-h", _where("action", "ALLOW"), "process.pid", 1234),
    (defender, "case-c1-defender-h", _where("defender.event_type", "detection"),
     "rule.name", "CobaltStrike.E"),
    (defender, "case-c1-defender-h", _where("defender.event_type", "detection"),
     "event.kind", "alert"),
    (defender, "case-c1-defender-h", _where("defender.event_type", "detection"),
     "event.category", ["malware"]),
    (defender, "case-c1-defender-h", _where("defender.event_type", "detection"),
     "event.type", ["info"]),
    (defender, "case-c1-defender-h", _where("defender.event_type", "detection"),
     "event.action", "detection"),
    (defender, "case-c1-defender-h", _where("defender.event_type", "exclusion_added"),
     "event.category", ["configuration"]),
    (defender, "case-c1-defender-h", _where("defender.event_type", "exclusion_added"),
     "event.type", ["creation"]),
    (defender, "case-c1-defender-h", _where("defender.event_type", "exclusion_removed"),
     "event.type", ["deletion"]),
    (transcripts, "case-c1-transcripts-h", _any, "process.args", ARGS),
    (transcripts, "case-c1-transcripts-h", _any, "process.args_count", 4),
    (transcripts, "case-c1-transcripts-h", _any, "process.command_line", HOST_APP),
    (transcripts, "case-c1-transcripts-h", _any, "process.executable", ARGS[0]),
    (transcripts, "case-c1-transcripts-h", _any, "event.start", "2023-01-25T14:30:00Z"),
    (transcripts, "case-c1-transcripts-h", _any, "event.end", "2023-01-25T14:30:05Z"),
    (transcripts, "case-c1-transcripts-h", _any, "event.duration", 5_000_000_000),
    (ssh, "case-c1-ssh-h", _where("ssh.event_type", "auth_accepted"),
     "event.category", ["authentication"]),
    (ssh, "case-c1-ssh-h", _where("ssh.event_type", "auth_accepted"), "event.type", ["start"]),
    (ssh, "case-c1-ssh-h", _where("ssh.event_type", "auth_accepted"),
     "event.outcome", "success"),
    (ssh, "case-c1-ssh-h", _where("ssh.event_type", "auth_failed"),
     "event.outcome", "failure"),
    (ssh, "case-c1-ssh-h", _where("ssh.event_type", "auth_accepted"),
     "event.action", "auth_accepted"),
    (ssh, "case-c1-ssh-h", _where("ssh.event_type", "auth_accepted"), "process.name", "sshd"),
    (wer, "case-c1-wer-h", _where("wer.event_type", "APPCRASH"), "error.code", "c0000005"),
    (wer, "case-c1-wer-h", _where("wer.event_type", "BEX64"), "error.code", "c0000409"),
    (wer, "case-c1-wer-h", _where("wer.event_type", "APPCRASH"), "wer.exception_code",
     "c0000005"),
    (wer, "case-c1-wer-h", _where("wer.event_type", "BEX64"), "wer.exception_code",
     "c0000409"),
    (tasks, "case-c1-tasks-h", _where("task.name", "Updater"), "process.executable", UPDATER),
    (tasks, "case-c1-tasks-h", _where("task.name", "Updater"), "process.args",
     [UPDATER, "-q", "C:\\a b\\c.cfg"]),
    (tasks, "case-c1-tasks-h", _where("task.name", "Updater"), "process.command_line",
     f'"{UPDATER}" -q "C:\\a b\\c.cfg"'),
    (tasks, "case-c1-tasks-h", _where("task.name", "Backup"), "process.command_line",
     "C:\\Tools\\bk.exe -f x.cfg"),
    (tasks, "case-c1-tasks-h", _where("task.name", "Backup"), "process.args",
     ["C:\\Tools\\bk.exe", "-f", "x.cfg"]),
    (tasks, "case-c1-tasks-h", _where("task.name", "Cleanup"), "process.args",
     ["C:\\Tools\\clean.exe"]),
    (tasks, "case-c1-tasks-h", _where("task.name", "Cleanup"), "process.command_line",
     "C:\\Tools\\clean.exe"),
    (tasks, "case-c1-tasks-h", _where("task.name", "Sync"), "process.executable",
     "C:\\Program Files\\Sync\\sync.exe"),
    (tasks, "case-c1-tasks-h", _where("task.name", "Sync"), "process.args",
     ["C:\\Program Files\\Sync\\sync.exe", "/s"]),
    (tasks, "case-c1-tasks-h", _where("task.name", "Sync"), "process.command_line",
     '"C:\\Program Files\\Sync\\sync.exe" /s'),
    (tasks, "case-c1-tasks-h", _where("task.name", "Lone"), "process.executable", LONE_QUOTE),
    (tasks, "case-c1-tasks-h", _where("task.name", "Inner"), "process.executable", INNER_QUOTE),
    (tasks, "case-c1-tasks-h", _where("task.name", "Updater"), "user.id", "S-1-5-18"),
    (tasks, "case-c1-tasks-h", _where("task.name", "Cleanup"), "user.name", "svc"),
    (tasks, "case-c1-tasks-h", _where("task.name", "Cleanup"), "user.domain", "CONTOSO"),
    (amcache, "case-c1-amcache-h", _any, "file.path", "c:\\users\\jdoe\\downloads\\tool.exe"),
    (amcache, "case-c1-amcache-h", _any, "file.hash.sha1",
     "0123456789abcdef0123456789abcdef01234567"),
    (amcache, "case-c1-amcache-h", _any, "file.name", "tool.exe"),
    (amcache, "case-c1-amcache-h", _any, "file.extension", "exe"),
    (amcache, "case-c1-amcache-h", _any, "file.size", 73728),
    (shimcache, "case-c1-shimcache-h", _any, "file.path", "C:\\Users\\jdoe\\Downloads\\tool.exe"),
    (registry, "case-c1-registry-h", _where("ValueName", "Updater"), "registry.key",
     "Microsoft\\Windows\\CurrentVersion\\Run"),
    (registry, "case-c1-registry-h", _where("ValueName", "Once"), "registry.key",
     "Microsoft\\Windows\\CurrentVersion\\RunOnce"),
    (registry, "case-c1-registry-h", _where("ValueName", "Updater"), "registry.value", "Updater"),
    (mft, "case-c1-mft-h", _any, "file.name", "tool.exe"),
    (mft, "case-c1-mft-h", _any, "file.extension", "exe"),
    (mft, "case-c1-mft-h", _any, "file.size", 73728),
    (prefetch_ez, "case-c1-prefetch-h", _any, "process.name", "TOOL.EXE"),
    (prefetch_plaso, "case-c1-prefetch-h", _any, "process.name", "TOOL.EXE"),
    (prefetch_volume, "case-c1-plaso-h", _any, "process.name", "TOOL.EXE"),
    (srum_ez, "case-c1-srum-h", _any, "user.id", SID),
    (srum_plaso, "case-c1-srum-h", _any, "user.id", SID),
    (srum_volume, "case-c1-plaso-h", _any, "user.id", SID),
    (srum_ez, "case-c1-srum-h", _any, "user.name", "jdoe"),
]  # fmt: skip

# a copy whose value is the raw column's own (as the parser stored it)
SAME_AS = [
    (mft, "case-c1-mft-h", "file.created", "Created0x10"),
    (mft, "case-c1-mft-h", "file.mtime", "LastModified0x10"),
    (mft, "case-c1-mft-h", "file.accessed", "LastAccess0x10"),
    (mft, "case-c1-mft-h", "file.ctime", "LastRecordChange0x10"),
    (timeline_wxt, "case-c1-timeline-h", "event.start", "StartTime"),
    (timeline_wxt, "case-c1-timeline-h", "event.end", "EndTime"),
    (timeline_scan, "case-c1-timeline-h", "event.start", "StartTime"),
    (timeline_scan, "case-c1-timeline-h", "event.end", "EndTime"),
]


def _row_id(row):
    return f"{row[0].__name__}-{row[3]}"


@pytest.mark.parametrize("route,index,choose,field,expected", ROWS, ids=map(_row_id, ROWS))
def test_parser_writes_ecs_copy(tmp_path, route, index, choose, field, expected):
    doc = choose(route(tmp_path))
    assert doc.get(field) == expected


@pytest.mark.parametrize(
    "route,index,field,raw", SAME_AS, ids=[f"{r[0].__name__}-{r[2]}" for r in SAME_AS]
)
def test_parser_copies_date_column(tmp_path, route, index, field, raw):
    doc = route(tmp_path)[0]
    assert doc.get(raw) and doc.get(field) == doc[raw]


@pytest.mark.parametrize("name", ["Updater", "Backup", "Cleanup", "Sync"])
def test_task_command_line_splits_back_to_its_args(tmp_path, name):
    from opensearch_mcp.winsplit import _argv

    doc = _where("task.name", name)(tasks(tmp_path))
    assert _argv(doc["process.command_line"]) == doc["process.args"]
    assert doc["process.args"][0] == doc["process.executable"]


@pytest.mark.parametrize(
    "name,command",
    [("Sync", QUOTED), ("Lone", LONE_QUOTE), ("Inner", INNER_QUOTE)],
    ids=["quoted", "lone", "inner"],
)
def test_task_command_keeps_its_raw_quotes(tmp_path, name, command):
    assert _where("task.name", name)(tasks(tmp_path))["task.command"] == command


# A report whose signature names no "Exception Code" (crafted; generic names P1..P8)
NO_CODE = _wer("CLR20r3", [(f"P{i}", f"v{i}") for i in range(1, 9)])


def test_a_report_naming_no_exception_code_keeps_sig_6_and_gets_no_error_code(tmp_path):
    from opensearch_mcp import parse_wer

    d = tmp_path / "AppCrash_x_3"
    d.mkdir()
    (d / "Report.wer").write_text(NO_CODE, encoding="utf-16")
    doc = parse_wer.parse_wer_file(d / "Report.wer")
    assert doc["wer.exception_code"] == "v7"
    assert "error.code" not in doc


@pytest.mark.parametrize(
    "route,column,value",
    [(amcache_programs, "Name", "tool.exe"), (amcache_drivers, "DriverName", "tool.sys")],
    ids=["programs", "drivers"],
)
def test_amcache_non_file_tables_get_no_file_copies(tmp_path, route, column, value):
    doc = route(tmp_path)[0]
    assert doc[column] == value
    assert not [k for k in doc if k.startswith("file.")]


SAME = object()  # the copy is the raw column's own value
_TARGET = [("LocalPath", "file.path", TOOL), ("FileSize", "file.size", 73728),
           ("TargetCreated", "file.created", SAME), ("TargetModified", "file.mtime", SAME),
           ("TargetAccessed", "file.accessed", SAME)]  # fmt: skip
# (route, index, key column, [(raw column, ECS field, expected)], a raw column the
# keyless row keeps): direct column copies only, and only on a row with the key column
EZ_FILE = [
    (lnk_ez, "case-c1-lnk-h", "LocalPath", _TARGET, "NetworkPath"),
    (jumplists_ez, "case-c1-jumplists-h", "LocalPath", _TARGET, "Path"),
    (recyclebin_ez, "case-c1-recyclebin-h", "FileName",
     [("FileName", "file.path", TOOL), ("FileSize", "file.size", 73728)], "SourceName"),
    (usn_ez, "case-c1-usn-h", "Name",
     [("Name", "file.name", "tool.exe"), ("Extension", "file.extension", "exe")], "Extension"),
]  # fmt: skip


@pytest.mark.parametrize(
    "route,index,key,copies,kept", EZ_FILE, ids=[r[0].__name__ for r in EZ_FILE]
)
def test_ez_file_copies_only_with_the_key_column(tmp_path, route, index, key, copies, kept):
    docs = route(tmp_path)
    keyed = next(d for d in docs if d.get(key))
    for column, field, expected in copies:
        assert keyed.get(column), column
        assert keyed.get(field) == (keyed[column] if expected is SAME else expected), field
    keyless = next(d for d in docs if not d.get(key))
    assert keyless.get(kept)
    assert not [k for k in keyless if k.startswith("file.")]


def test_raw_fields_stay_beside_the_copies(tmp_path):
    doc = iis(tmp_path)[0]
    assert doc["cs-method"] == "POST" and doc["sc-status"] == "302"
    assert doc.get("http.request.method") == "POST"
    reg = registry(tmp_path)[0]
    assert reg["KeyPath"].startswith("ROOT\\") and "registry.key" in reg


def test_ecs_copies_leave_record_ids_unchanged(tmp_path):
    """The id is computed before the copies, so a record keeps the id it had."""
    from opensearch_mcp import parse_w3c

    log = tmp_path / "u_ex230125.log"
    log.write_text(IIS)
    ids = []

    def capture(client, actions, **kw):
        ids.extend(a["_id"] for a in actions)
        return len(actions), 0

    with patch("opensearch_mcp.parse_w3c.flush_bulk", side_effect=capture):
        parse_w3c.parse_w3c_log(log, MagicMock(), "case-c1-iis-h", "H1", parse_method="iis-w3c")
        parse_w3c.parse_w3c_log(log, MagicMock(), "case-c1-iis-h", "H1")
    assert ids[0] == ids[1]
    doc = iis(tmp_path)[0]
    assert "http.request.method" in doc


# --- every ECS field a row expects is declared in its index's template ------------


def _governing(index: str) -> dict:
    from opensearch_mcp.mappings import _TEMPLATES_REGISTRY

    best = None
    for _name, file in _TEMPLATES_REGISTRY:
        t = json.loads((MAPPINGS / file).read_text())
        if any(fnmatch.fnmatchcase(index, p) for p in t["index_patterns"]):
            if best is None or t.get("priority", 0) > best.get("priority", 0):
                best = t
    assert best is not None, index
    return best["template"]["mappings"]["properties"]


NUMBER = {"long", "integer"}
DATES = {"event.start", "event.end", "file.created", "file.mtime", "file.accessed", "file.ctime"}
NUMBERS = {
    "http.response.status_code", "http.response.bytes", "http.request.bytes", "event.duration",
    "source.port", "destination.port", "process.pid", "process.args_count", "file.size",
}  # fmt: skip
TEXT_KEYWORD = {"process.command_line", "url.original"}

DECLARED = sorted(
    {(r[1], r[3]) for r in ROWS}
    | {(r[1], r[2]) for r in SAME_AS}
    | {(r[1], c[1]) for r in EZ_FILE for c in r[3]}
)


@pytest.mark.parametrize("index,field", DECLARED, ids=[f"{i}-{f}" for i, f in DECLARED])
def test_ecs_copy_declared_in_template(index, field):
    props = _governing(index)
    assert field in props, f"{field} not declared for {index}"
    kind = props[field]["type"]
    if field in NUMBERS:
        assert kind in NUMBER
    elif field in DATES:
        assert kind == "date"
    elif field in TEXT_KEYWORD:
        assert kind == "text" and props[field]["fields"]["keyword"]["type"] == "keyword"
    else:
        assert kind == "keyword"
