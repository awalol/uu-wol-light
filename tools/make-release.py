"""Package only the independently implemented executable and deployment files."""
from pathlib import Path
import gzip
import hashlib
import io
import json
import struct
import tarfile
import os

ROOT=Path(__file__).resolve().parent.parent
DIST=ROOT/"dist"
DIST.mkdir(exist_ok=True)


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    results=json.loads((ROOT/"build/integration/results.json").read_text())
    assert len(results)==12 and all(r["passed"] for r in results)
    probe=json.loads((ROOT/"build/integration/public-tls-probes.json").read_text())
    assert len(probe)==4 and all(r["passed"] for r in probe)
    lan=json.loads((ROOT/"build/integration/lan-results.json").read_text())
    assert len(lan)==2 and all(r["passed"] for r in lan)
    for row in results+probe+lan:
        name="uu-wol-mipsel" if row["endian"]=="le" else "uu-wol-mips"
        assert row["binary_sha256"]==digest(DIST/name)
    bearssl=Path(os.environ.get('UU_WOL_BEARSSL',ROOT/'tools/.cache/bearssl-0.6'))
    zig=Path(os.environ['UU_WOL_ZIG']).parent if os.environ.get('UU_WOL_ZIG') else ROOT/'tools/.cache/zig-windows-x86_64-0.13.0'
    notices="BearSSL 0.6\n============\n"+(bearssl/"LICENSE.txt").read_text()
    notices+="\n\nmusl\n====\n"+(zig/"lib/libc/musl/COPYRIGHT").read_text()
    notices+="\n\nZig compiler runtime\n====================\n"+(zig/"LICENSE").read_text()
    (DIST/"THIRD-PARTY-NOTICES.txt").write_text(notices,encoding="utf-8")
    binaries=[]
    for name,endian in [("uu-wol-mipsel",1),("uu-wol-mips",2)]:
        p=DIST/name;b=p.read_bytes();order="<" if endian==1 else ">"
        assert b[:4]==b"\x7fELF" and b[4]==1 and b[5]==endian
        assert struct.unpack_from(order+"H",b,18)[0]==8
        flags=struct.unpack_from(order+"I",b,36)[0]
        assert flags&0xf0000000==0x70000000 and flags&0x1000
        phoff=struct.unpack_from(order+"I",b,28)[0]
        phentsize,phnum=struct.unpack_from(order+"HH",b,42)
        ph=[struct.unpack_from(order+"8I",b,phoff+i*phentsize) for i in range(phnum)]
        assert not any(p[0]==3 for p in ph)
        abi=next(p for p in ph if p[0]==0x70000003)
        assert b[abi[1]+7]==3
        binaries.append({"file":name,"bytes":len(b),"sha256":digest(p),
                         "architecture":"MIPS32r2","abi":"o32","float":"soft",
                         "endian":"little" if endian==1 else "big","link":"static musl/BearSSL"})
    sources=list((ROOT/"src").glob("*"))+list((ROOT/"packaging").glob("*"))
    manifest={
        "software":"uu-wol","version":"0.2.0","date":"2026-12-16",
        "protocol_sample":"openwrt-mipsel/v14.14.4/uuplugin",
        "sample_uuplugin_sha256":json.loads((ROOT/'analysis/sample-manifest.json').read_text())['binary']['sha256'],
        "sample_uuplugin_bytes":json.loads((ROOT/'analysis/sample-manifest.json').read_text())['binary']['bytes'],
        "binaries":binaries,
        "validation":{"mips_linux_mock_tls_cases":12,
            "public_tls_probes":probe,
            "mips_lan_http_https_activation":lan,
            "bound_RSS_KiB":[r["VmRSS_KiB"] for r in results if r["case"] in ("bound","rsa-bound")],
            "real_user_uu_account_binding_tested":False,
            "real_router_and_computer_wakeup_tested":False},
        "source_sha256":{str(p.relative_to(ROOT)).replace("\\","/"):digest(p) for p in sources},
        "packages":["uu-wol-mipsel.tar.gz","uu-wol-mips.tar.gz"],
    }
    text=json.dumps(manifest,indent=2,ensure_ascii=False)+"\n"
    (DIST/"build-manifest.json").write_text(text,encoding="utf-8")
    for row in binaries:
        files=[
            ("uu-wol",DIST/row["file"],0o755),
            ("uu-wol.conf",ROOT/"packaging/uu-wol.conf",0o644),
            ("uu-wol.init",ROOT/"packaging/uu-wol.init",0o755),
            ("README.md",ROOT/"README.md",0o644),
            ("LICENSE",ROOT/"LICENSE",0o644),
            ("THIRD-PARTY-NOTICES.txt",DIST/"THIRD-PARTY-NOTICES.txt",0o644),
            ("build-manifest.json",DIST/"build-manifest.json",0o644),
        ]
        out=io.BytesIO()
        with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as tf:
            for name,path,mode in files:
                data=path.read_bytes();info=tarfile.TarInfo(name)
                info.size=len(data);info.mode=mode;info.mtime=0
                tf.addfile(info,io.BytesIO(data))
        p=DIST/(row["file"]+".tar.gz")
        p.write_bytes(gzip.compress(out.getvalue(),compresslevel=9,mtime=0))
        with tarfile.open(p,"r:gz") as tf:
            assert tf.getnames()==[x[0] for x in files]
            assert tf.extractfile("uu-wol").read()==(DIST/row["file"]).read_bytes()
            assert tf.getmember("uu-wol").mode==0o755
    sums=[p for p in DIST.iterdir() if p.name!="SHA256SUMS"]
    (DIST/"SHA256SUMS").write_text("".join(digest(p)+"  "+p.name+"\n" for p in sorted(sums)))
    print(json.dumps({"binaries":binaries,"packages":[
        {"file":n,"bytes":(DIST/n).stat().st_size,"sha256":digest(DIST/n)}
        for n in manifest["packages"]]},indent=2))


if __name__=="__main__":main()
