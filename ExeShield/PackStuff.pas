unit PackStuff;

interface

uses Windows, SysUtils, PeLib, Classes, DIUclApi, Dialogs, Math, Loader, MiscsFuncs, RC4;

procedure UpdateHeader(SecIndex: Integer; NewSize: Dword);
procedure UpdateStatus(TextSize: Cardinal; CodeSize: Cardinal; State: Integer; User: Pointer);
function PackSection(WMemFile: TMemoryStream; Offset, Size, Alignement, CompressionLevel: Dword; Cb: ucl_progress_callback_p; Key: PChar): Dword;
function PackPE(var WMemFile: TMemoryStream; CompressionLevel: Integer; Func: Pointer; var SectionsData: array of TPackedSection; Key : String): Dword;

var DosHeader : PIMAGE_DOS_HEADER;
    PeHead  : PIMAGE_NT_HEADERS;
    SecHead : PIMAGE_SECTION_HEADER;
    PeFHead : PIMAGE_FILE_HEADER;
    PeOHead : PIMAGE_OPTIONAL_HEADER;
    PreSec : PIMAGE_SECTION_HEADER;
    NewStream : TMemoryStream;
    CompressedMem : TMemoryStream;
    TotalSize, CurrentSize, Previous : Dword;
    var GFunc : procedure(TSize, CurSize : Dword);

    CallBack : ucl_progress_callback_t;

implementation

procedure UpdateHeader(SecIndex: Integer; NewSize: Dword);
var DosH : PIMAGE_DOS_HEADER;
    PeH  : PIMAGE_NT_HEADERS;
    PeOH : PIMAGE_OPTIONAL_HEADER;
    PreSecH, SecH : PIMAGE_SECTION_HEADER;
    i : Integer;
    NewAddr, IsExec, Characteristic : Dword;
begin
DosH := PIMAGE_DOS_HEADER(NewStream.Memory);
PeH := PIMAGE_NT_HEADERS(Longword(DosH) + Longword(DosH.e_lfanew));
PeOH := PIMAGE_OPTIONAL_HEADER(LongWord(DosH) + Longword(DosH.e_lfanew) + 24);
SecH := PIMAGE_SECTION_HEADER(PeH);
PreSecH := PIMAGE_SECTION_HEADER(PeH);
Inc(PIMAGE_NT_HEADERS(SecH));
Inc(PIMAGE_NT_HEADERS(PreSecH));
i := 1;
while (i <> SecIndex) do begin
      Inc(PreSecH);
      Inc(SecH);
      Inc(i);
end;
if SecIndex <> 1 then
begin
     Dec(PreSecH);
     NewAddr := PreSecH.PointerToRawData + PreSecH.SizeOfRawData;
     while (NewAddr mod PeOHead.FileAlignment <> 0) do Inc(NewAddr);
     SecH.PointerToRawData := NewAddr;
end;
SecH.SizeOfRawData := NewSize;
if ((RvaToOffset(NewStream, PeOH.DataDirectory[2].VirtualAddress).Base <> SecH.VirtualAddress) and
   (RvaToOffset(NewStream, PeOH.DataDirectory[1].VirtualAddress).Base <> SecH.VirtualAddress)) then
   //(RvaToOffset(NewStream, PeOH.DataDirectory[0].VirtualAddress).Base <> SecH.VirtualAddress)) then
begin
Characteristic := SecH.Characteristics;
Asm
   TEST Characteristic, IMAGE_SCN_MEM_WRITE
   JNZ @@L1
   MOV IsExec, 0
   JMP @@End
@@L1:
   MOV IsExec, 1
@@End:
end;
if (IsExec = 0) then SecH.Characteristics := SecH.Characteristics xor IMAGE_SCN_MEM_WRITE;
end;
end;

procedure UpdateStatus(TextSize: Cardinal; CodeSize: Cardinal; State: Integer; User: Pointer);
var Func : procedure(TSize, CurSize : Dword);
begin
Func := User;
Func(TotalSize, CurrentSize);
if (Previous > TextSize) then Previous := 0;
CurrentSize := CurrentSize + (TextSize - Previous);
Previous := TextSize;
end;

function PackSection(WMemFile: TMemoryStream; Offset, Size, Alignement, CompressionLevel: Dword; Cb: ucl_progress_callback_p; Key: PChar): Dword;
var CompressedSize : Dword;
    OldPos : Int64;
    Buffer : PChar;
    TmpStream : TMemoryStream;
    Err : Integer;
begin

if (CompressionLevel <> 0) then
begin
     CompressedSize := ucl_output_block_size(Size);
     while (CompressedSize mod Alignement <> 0) do Inc(CompressedSize);
     Buffer := AllocMem(CompressedSize);
     Err := ucl_nrv2e_99_compress(Pointer(Int64(WMemFile.Memory) + Offset), Size, Pointer(Buffer), CompressedSize, Cb, CompressionLevel, nil, nil);
     if Err <> UCL_E_OK then
     begin
          ShowMessage('Compression Error.. Aborting & Exiting..');
          ExitProcess(Err);
     end;
     while (CompressedSize mod Alignement <> 0) do Inc(CompressedSize);
     RC4CryptBlock(Dword(Buffer), CompressedSize, Dword(Key), Length(Key));
end
else
begin
     CompressedSize := Size;
     Buffer := AllocMem(CompressedSize);
     OldPos := WMemFile.Position;
     WMemFile.Seek(Offset, soFromBeginning);
     WMemFile.ReadBuffer(Buffer^, Size);
     WMemFile.Seek(OldPos, soFromBeginning);
     CurrentSize := CurrentSize + Size;
     GFunc(TotalSize, CurrentSize);
end;

TmpStream := TMemoryStream.Create;
TmpStream.LoadFromStream(NewStream);
CompressedMem := TMemoryStream.Create;
CompressedMem.SetSize(TmpStream.Size + CompressedSize);
TmpStream.ReadBuffer(CompressedMem.Memory^, TmpStream.Size);
CompressedMem.Seek(TmpStream.Size, soFromBeginning);
CompressedMem.WriteBuffer(Buffer^, CompressedSize);
FreeMem(Buffer);
NewStream.Free;
TmpStream.Free;
NewStream := CompressedMem;

Result := CompressedSize;
end;

function PackPE(var WMemFile: TMemoryStream; CompressionLevel: Integer; Func: Pointer; var SectionsData: array of TPackedSection; Key : String): Dword;
var i, Err: Integer;
    PackedSize, Size, CompSize, RsRcSize : Dword;
begin
GFunc := Func;
Err := ucl_init;
if Err <> UCL_E_OK then
begin
     ShowMessage('Compression Error.. Aborting & Exiting..');
     ExitProcess(Err);
end;
CallBack.Callback := UpdateStatus;
CallBack.User := Func;
NewStream := TMemoryStream.Create;
DosHeader := PIMAGE_DOS_HEADER(WMemFile.Memory);
PeHead := PIMAGE_NT_HEADERS(Longword(DosHeader) + Longword(DosHeader.e_lfanew));
PeOHead := PIMAGE_OPTIONAL_HEADER(LongWord(DosHeader) + Longword(DosHeader.e_lfanew) + 24);
SecHead := PIMAGE_SECTION_HEADER(PeHead);
Inc(PIMAGE_NT_HEADERS(SecHead));

RsRcSize := PeOHead.DataDirectory[2].Size;
while (RsRcSize mod PeOHead.FileAlignment <> 0) do Inc(RsRcSize);
CurrentSize := 0;
Previous := 0;
TotalSize := WMemFile.Size - SecHead.PointerToRawData - RsRcSize;
PackedSize := SecHead.PointerToRawData;
Size := SecHead.PointerToRawData;

NewStream.SetSize(SecHead.PointerToRawData);
WMemFile.ReadBuffer(NewStream.Memory^, SecHead.PointerToRawData);
for i:=1 to PeHead.FileHeader.NumberOfSections do
begin
     if ((RvaToOffset(WMemFile, PeOHead.DataDirectory[2].VirtualAddress).Base <> SecHead.VirtualAddress) and
        (RvaToOffset(WMemFile, PeOHead.DataDirectory[1].VirtualAddress).Base <> SecHead.VirtualAddress)) then
        //(RvaToOffset(WMemFile, PeOHead.DataDirectory[0].VirtualAddress).Base <> SecHead.VirtualAddress)) then
     begin
          CompSize := PackSection(WMemFile, SecHead.PointerToRawData, SecHead.SizeOfRawData, PeOHead.FileAlignment, CompressionLevel, Addr(CallBack), PChar(Key));
          SectionsData[i].VirtualAddress := SecHead.VirtualAddress + PeOHead.ImageBase;
          SectionsData[i].Size := SecHead.SizeOfRawData;
          SectionsData[i].PackedSize := CompSize;
     end
     else
     begin
          CompSize := PackSection(WMemFile, SecHead.PointerToRawData, SecHead.SizeOfRawData, PeOHead.FileAlignment, 0, Addr(CallBack), PChar(Key));
          SectionsData[i].VirtualAddress := $BADC0DE;
     end;
     PackedSize := PackedSize + CompSize;
     UpdateHeader(i, CompSize);
     Size := Size + SecHead.SizeOfRawData;
     Inc(SecHead);
end;
SectionsData[PeHead.FileHeader.NumberOfSections + 1].VirtualAddress := 0;
WMemFile.Free;
WMemFile := NewStream;
if ((PackedSize + $1000) >= Size) then Result := 0
else Result := Floor((PackedSize * 100) / Size);
end;

end.
