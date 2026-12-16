"""Build deterministic OpenWrt 24 IPKs from the verified MIPS release.

OpenWrt 24's scripts/ipkg-build uses a gzip/tar outer archive containing
debian-binary, data.tar.gz and control.tar.gz. No host package install is run.
"""
from pathlib import Path
import argparse
import gzip
import hashlib
import io
import json
import shutil
import struct
import tarfile

ROOT=Path(__file__).resolve().parent.parent
OUT=ROOT/'dist/openwrt24'
VERSION='0.2.0-4'


def sha(data):return hashlib.sha256(data).hexdigest()


def archive(files):
    """name -> (bytes, Unix mode); include deterministic parent directories."""
    buf=io.BytesIO();dirs={'.'}
    for name in files:
        parent=Path(name).parent
        while str(parent)!='.':dirs.add(parent.as_posix());parent=parent.parent
    with tarfile.open(fileobj=buf,mode='w',format=tarfile.USTAR_FORMAT) as tf:
        for name in sorted(dirs,key=lambda n:(n.count('/'),n)):
            entry=tarfile.TarInfo('./' if name=='.' else './'+name+'/')
            entry.type=tarfile.DIRTYPE;entry.mode=0o755;entry.mtime=0;tf.addfile(entry)
        for name,(data,mode) in sorted(files.items()):
            entry=tarfile.TarInfo('./'+name);entry.size=len(data);entry.mode=mode;entry.mtime=0
            tf.addfile(entry,io.BytesIO(data))
    return buf.getvalue()


def gz(files):return gzip.compress(archive(files),compresslevel=9,mtime=0)


def payload(directory):
    files={}
    for p in sorted(directory.rglob('*')):
        if not p.is_file():continue
        name=p.relative_to(directory).as_posix()
        mode=0o755 if name.startswith(('etc/init.d/','etc/hotplug.d/','usr/libexec/')) else 0o644
        files[name]=(p.read_bytes().replace(b'\r\n',b'\n'),mode)
    return files


def build_ipk(name,arch,files,depends,out,conffiles=(),scripts=None,replaces=None,conflicts=None):
    data=archive(files)
    description='UU remote Wake-on-LAN client with UCI and procd supervision' if name=='uu-wol' else 'LuCI configuration and status for UU remote Wake-on-LAN'
    control=(f'Package: {name}\nVersion: {VERSION}\nArchitecture: {arch}\n'
             f'Maintainer: UU WOL contributors\nSection: {"net" if name=="uu-wol" else "luci"}\n'
             f'Priority: optional\nLicense: MIT\nInstalled-Size: {len(data)}\n'
             f'Depends: {depends}\n'
             + (f'Replaces: {replaces}\n' if replaces else '')
             + (f'Conflicts: {conflicts}\n' if conflicts else '')
             + f'Description: {description}\n').encode()
    meta={'control':(control,0o644)}
    if conffiles:meta['conffiles']=((''.join('/'+x+'\n' for x in conffiles)).encode(),0o644)
    for key,p in (scripts or {}).items():meta[key]=(p.read_bytes().replace(b'\r\n',b'\n'),0o755)
    contents={'debian-binary':(b'2.0\n',0o644),'data.tar.gz':(gzip.compress(data,compresslevel=9,mtime=0),0o644),
              'control.tar.gz':(gz(meta),0o644)}
    out.mkdir(parents=True,exist_ok=True)
    dest=out/f'{name}_{VERSION}_{arch}.ipk';dest.write_bytes(gz(contents))
    # Re-open the actual package and verify its control, bytes, and modes.
    with tarfile.open(dest,'r:gz') as tf:
        assert tf.extractfile('./debian-binary').read()==b'2.0\n'
        with tarfile.open(fileobj=io.BytesIO(tf.extractfile('./control.tar.gz').read()),mode='r:gz') as ct:
            assert ct.extractfile('./control').read()==control
            for script in scripts or {}:assert ct.getmember('./'+script).mode==0o755
            if conffiles:assert ct.extractfile('./conffiles').read()==meta['conffiles'][0]
        with tarfile.open(fileobj=io.BytesIO(tf.extractfile('./data.tar.gz').read()),mode='r:gz') as dt:
            assert all(m.uid==m.gid==0 for m in dt.getmembers())
            for path,(expected,mode) in files.items():
                assert dt.extractfile('./'+path).read()==expected
                assert dt.getmember('./'+path).mode==mode
    return {'file':dest.name,'bytes':dest.stat().st_size,'sha256':sha(dest.read_bytes()),'architecture':arch,
            'installed_payload_bytes':sum(len(x[0]) for x in files.values()),'files':{n:{'bytes':len(b),'mode':oct(m),'sha256':sha(b)} for n,(b,m) in files.items()}}


def core_files(binary):
    files=payload(ROOT/'openwrt/uu-wol/files')
    frontend=payload(ROOT/'openwrt/luci-app-uu-wol/files')
    assert not files.keys() & frontend.keys(), 'Overlapping core/frontend payload paths'
    files.update(frontend)
    files['usr/bin/uu-wol']=(binary.read_bytes(),0o755)
    files['usr/share/licenses/uu-wol/LICENSE']=((ROOT/'LICENSE').read_bytes(),0o644)
    files['usr/share/licenses/uu-wol/THIRD-PARTY-NOTICES.txt']=((ROOT/'dist/THIRD-PARTY-NOTICES.txt').read_bytes(),0o644)
    return files


def build_core(arch,binary,out):
    return build_ipk('uu-wol',arch,core_files(binary),'luci-base, uci, ubus, jshn, procd',out,
        ('etc/config/uu_wol',),{'postinst':ROOT/'openwrt/uu-wol/postinst','prerm':ROOT/'openwrt/uu-wol/prerm'},
        replaces='luci-app-uu-wol')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--test-x86',type=Path)
    parser.add_argument('--require-validation',action='store_true')
    args=parser.parse_args()
    release=json.loads((ROOT/'dist/build-manifest.json').read_text())
    for row in release['binaries']:
        b=(ROOT/'dist'/row['file']).read_bytes()
        assert sha(b)==row['sha256'] and b[:4]==b'\x7fELF'
        endian='<' if row['endian']=='little' else '>'
        assert struct.unpack_from(endian+'H',b,18)[0]==8
    for name,expected in release['source_sha256'].items():
        if name.startswith('src/'):
            assert sha((ROOT/name).read_bytes())==expected,'Verified native source changed: '+name
    rows=[]
    for arch,binary in [('mipsel_24kc','uu-wol-mipsel'),('mips_24kc','uu-wol-mips')]:
        rows.append(build_core(arch,ROOT/'dist'/binary,OUT))
    if args.test_x86:
        b=args.test_x86.read_bytes();assert b[:4]==b'\x7fELF' and struct.unpack_from('<H',b,18)[0]==62
        testout=ROOT/'build/openwrt24/packages'
        build_core('x86_64',args.test_x86,testout)
    bundles=[]
    for label,core in [('mipsel',rows[0]),('mips',rows[1])]:
        selected=[core]
        files={x['file']:((OUT/x['file']).read_bytes(),0o644) for x in selected}
        files['SHA256SUMS']=(''.join(x['sha256']+'  '+x['file']+'\n' for x in selected).encode(),0o644)
        files['install.sh']=((ROOT/'packaging/install-openwrt24.sh').read_bytes().replace(b'\r\n',b'\n'),0o755)
        files['README.md']=((ROOT/'packaging/README-IPK.md').read_bytes(),0o644)
        p=OUT/f'uu-wol-openwrt24-{label}.tar.gz';p.write_bytes(gz(files))
        bundles.append({'file':p.name,'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())})
    sdk=ROOT/'openwrt/uu-wol/binaries';sdk.mkdir(exist_ok=True)
    for name in ['uu-wol-mipsel','uu-wol-mips']:
        shutil.copyfile(ROOT/'dist'/name,sdk/name)
    for name,source in [('LICENSE',ROOT/'LICENSE'),('THIRD-PARTY-NOTICES.txt',ROOT/'dist/THIRD-PARTY-NOTICES.txt')]:
        shutil.copyfile(source,sdk/name)
    source={}
    for p in sorted((ROOT/'openwrt').rglob('*')):
        if p.is_file():source[p.relative_to(ROOT).as_posix()]=(p.read_bytes(),0o644)
    source['README-IPK.md']=((ROOT/'packaging/README-IPK.md').read_bytes(),0o644)
    src=OUT/'uu-wol-openwrt24-package-source.tar.gz';src.write_bytes(gz(source))
    manifest={'version':VERSION,'date':'2026-12-16','openwrt':'24.10 / opkg IPK',
              'native_version':'0.2.0','native_binaries_unchanged':True,'user_confirmed_uu_app_binding':True,
              'packaging':'single IPK per architecture: client, LuCI and supervision',
              'packages':rows,'bundles':bundles,'source':{'file':src.name,'bytes':src.stat().st_size,'sha256':sha(src.read_bytes())}}
    if args.require_validation:
        install=json.loads((ROOT/'build/openwrt24/single-package-results.json').read_text())
        browser=json.loads((ROOT/'build/openwrt24/ui-results.json').read_text())
        assert install['passed'] and browser['passed']
        for row in rows:
            assert install['package_sha256'][row['architecture']]==row['sha256']
        assert install['helper_sha256']==sha((ROOT/'openwrt/uu-wol/files/usr/libexec/uu-wol-helper').read_bytes())
        assert browser['frontend_source_sha256']==sha((ROOT/'openwrt/luci-app-uu-wol/files/www/luci-static/resources/view/uuwol.js').read_bytes())
        assert browser['manual_wol_udp_bytes']==102
        manifest['validation']={'installation_and_supervision':install,'browser':browser,
            'browser_scope':'Earlier successful browser tests on identical LuCI source; combined-package regression verified with opkg and file hashes',
            'environment':'Full isolated OpenWrt 24.10.5 x86 VM; same-source x86 test binary',
            'delivered_mips_binaries':'Unchanged previously verified MIPS 0.2.0 binaries; user confirmed phone binding'}
        preview=ROOT/'build/openwrt24/luci-uu-wol.png'
        if preview.exists():
            shutil.copyfile(preview,OUT/'luci-preview.png')
            manifest['preview']={'file':'luci-preview.png','bytes':preview.stat().st_size,'sha256':sha(preview.read_bytes())}
    (OUT/'package-manifest.json').write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+'\n')
    files=[p for p in OUT.iterdir() if p.is_file() and p.name!='SHA256SUMS']
    (OUT/'SHA256SUMS').write_text(''.join(sha(p.read_bytes())+'  '+p.name+'\n' for p in sorted(files)))
    print(json.dumps({'packages':[{k:r[k] for k in ['file','bytes','architecture','installed_payload_bytes']} for r in rows],
                      'bundles':bundles},indent=2))


if __name__=='__main__':main()
