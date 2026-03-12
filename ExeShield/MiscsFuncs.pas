unit MiscsFuncs;

interface

uses Windows, SysUtils, PeLib, Classes;

type TOffsetNSection = record
     Offset, Size, Base : Dword;
     Section : String;
     FFlag : Boolean;
end;

procedure AddSig(WMemFile: TMemoryStream);
procedure UpdateEP(WMemFile: TMemoryStream; NewEP: Dword);

function ValidPe(WMemFile: TMemoryStream) : Boolean;
function VerifPlace(WMemFile: TMemoryStream) : Boolean;
function ExeShilded(WMemFile: TMemoryStream) : Boolean;
function GetOEP(WMemFile: TMemoryStream): Dword;
function GetBaseOf(WMemFile: TMemoryStream; CodeOrData: Byte): Dword;
function GetImageBase(WMemFile: TMemoryStream): Dword;
function DumpIAT(WMemFile: TMemoryStream): PChar;
function BiggestRS(WMemFile: TMemoryStream): Dword;
function RvaToOffset(WMemFile: TMemoryStream; RVA : Dword) : TOffsetNSection;
function AddSection(var WMemFile: TMemoryStream; BiggestRawSize: Dword; var LoaderSectionVA: Dword; SecHSpace: Boolean):Dword;

var DosHeader : PIMAGE_DOS_HEADER;
    PeHead  : PIMAGE_NT_HEADERS;
    SecHead : PIMAGE_SECTION_HEADER;
    PeFHead : PIMAGE_FILE_HEADER;
    PeOHead : PIMAGE_OPTIONAL_HEADER;
    PreSec : PIMAGE_SECTION_HEADER;
    NewFileStream : TMemoryStream;

implementation

function ValidPe(WMemFile: TMemoryStream) : Boolean;
begin
try
        DosHeader := PIMAGE_DOS_HEADER(WMemFile.Memory);
        PeHead := PIMAGE_NT_HEADERS(Longword(DosHeader) + Longword(DosHeader.e_lfanew));
        if (DosHeader.e_magic <> IMAGE_DOS_SIGNATURE) or (PeHead.Signature <> IMAGE_NT_SIGNATURE) then Result:=false
        else Result:=true;
except
        Result := False;
end;
end;

procedure AddSig(WMemFile: TMemoryStream);
var Buffer : PChar;
    OldPos : Int64;
begin
DosHeader := PIMAGE_DOS_HEADER(WMemFile.Memory);
DosHeader.e_res[0] := $BADC;
DosHeader.e_res[1] := $0DEC;
DosHeader.e_res[2] := $F00D;
Buffer := 'EXESHIELDED';
OldPos := WMemFile.Position;
WMemFile.Seek($28, soFromBeginning);
WMemFile.WriteBuffer(Buffer^, 11);
WMemFile.Seek(OldPos, soFromBeginning);
end;

procedure UpdateEP(WMemFile: TMemoryStream; NewEP: Dword);
begin
DosHeader := PIMAGE_DOS_HEADER(WMemFile.Memory);
PeOHead := PIMAGE_OPTIONAL_HEADER(LongWord(DosHeader) + Longword(DosHeader.e_lfanew) + 24);
PeOHead.AddressOfEntryPoint := NewEP;
end;

function ExeShilded(WMemFile: TMemoryStream) : Boolean;
var Buffer : PChar;
    OldPos : Int64;
begin
Buffer := AllocMem(12);
OldPos := WMemFile.Position;
WMemFile.Seek($28, soFromBeginning);
WMemFile.ReadBuffer(Buffer^, 11);
WMemFile.Seek(OldPos, soFromBeginning);
if (((DosHeader.e_res[0] = $BADC) and (DosHeader.e_res[1] = $0DEC) and (DosHeader.e_res[2] = $F00D))
   or (Buffer = 'EXESHIELDED')) then Result := True
else
   Result := False;
end;

function VerifPlace(WMemFile: TMemoryStream) : Boolean;
var i : Integer;
begin
DosHeader := PIMAGE_DOS_HEADER(WMemFile.Memory);
PeHead := PIMAGE_NT_HEADERS(Longword(DosHeader) + Longword(DosHeader.e_lfanew));
SecHead := PIMAGE_SECTION_HEADER(PeHead);

Inc(PIMAGE_NT_HEADERS(SecHead));

for i:=1 to PeHead.FileHeader.NumberOfSections do Inc(SecHead);

if ((SecHead.Name ='') and (SecHead.PhysicalAddress = 0) and (SecHead.VirtualAddress = 0) and (SecHead.SizeOfRawData = 0)
and (SecHead.PointerToRawData = 0) and (SecHead.PointerToRelocations = 0) and (SecHead.PointerToLinenumbers = 0) and (SecHead.NumberOfRelocations = 0) and (SecHead.NumberOfLinenumbers =0)
and (SecHead.Characteristics = 0)) then VerifPlace := True
else VerifPlace := False;
end;

function GetOEP(WMemFile: TMemoryStream): Dword;
begin
DosHeader := PIMAGE_DOS_HEADER(WMemFile.Memory);
PeOHead := PIMAGE_OPTIONAL_HEADER(LongWord(DosHeader) + Longword(DosHeader.e_lfanew) + 24);
Result := PeOHead.AddressOfEntryPoint;
end;

function GetBaseOf(WMemFile: TMemoryStream; CodeOrData: Byte): Dword;
begin
DosHeader := PIMAGE_DOS_HEADER(WMemFile.Memory);
PeOHead := PIMAGE_OPTIONAL_HEADER(LongWord(DosHeader) + Longword(DosHeader.e_lfanew) + 24);
if (CodeOrData = 1) then
   Result := PeOHead.BaseOfCode
else
   Result := PeOHead.BaseOfData;
end;

function GetImageBase(WMemFile: TMemoryStream): Dword;
begin
DosHeader := PIMAGE_DOS_HEADER(WMemFile.Memory);
PeOHead := PIMAGE_OPTIONAL_HEADER(LongWord(DosHeader) + Longword(DosHeader.e_lfanew) + 24);
Result := PeOHead.ImageBase;
end;

function BiggestRS(WMemFile: TMemoryStream): Dword;
var DosH : PIMAGE_DOS_HEADER;
    PeH  : PIMAGE_NT_HEADERS;
    PeOH : PIMAGE_OPTIONAL_HEADER;
    SecH : PIMAGE_SECTION_HEADER;
    i : Integer;
    Biggest : Dword;
begin
Biggest := 0;
DosH := PIMAGE_DOS_HEADER(WMemFile.Memory);
PeH := PIMAGE_NT_HEADERS(Longword(DosH) + Longword(DosH.e_lfanew));
PeOH := PIMAGE_OPTIONAL_HEADER(LongWord(DosHeader) + Longword(DosHeader.e_lfanew) + 24);
SecH := PIMAGE_SECTION_HEADER(PeH);
Inc(PIMAGE_NT_HEADERS(SecH));
for i:=1 to PeH.FileHeader.NumberOfSections-1 do begin
    if ((SecH.SizeOfRawData > Biggest) and (SecH.VirtualAddress <> PeOH.DataDirectory[2].VirtualAddress)) then Biggest := SecH.SizeOfRawData;
    Inc(SecH);
end;
Result := Biggest;
end;

function DumpIAT(WMemFile: TMemoryStream): PChar;
var DosH : PIMAGE_DOS_HEADER;
    PeOH : PIMAGE_OPTIONAL_HEADER;
    Buffer : PChar;
    Offset : Dword;
    OldPos : Int64;
begin
DosH := PIMAGE_DOS_HEADER(WMemFile.Memory);
PeOH := PIMAGE_OPTIONAL_HEADER(LongWord(DosH) + Longword(DosH.e_lfanew) + 24);

Buffer := AllocMem(PeOHead.DataDirectory[1].Size);
Offset := RvaToOffset(WMemFile, PeOH.DataDirectory[1].VirtualAddress).Offset;
OldPos := WMemFile.Position;
WMemFile.Seek(Offset, soFromBeginning);
WMemFile.ReadBuffer(Buffer^, PeOH.DataDirectory[1].Size);
WMemFile.Seek(OldPos, soFromBeginning);
Result := Buffer;
end;

function AddSection(var WMemFile: TMemoryStream; BiggestRawSize: Dword; var LoaderSectionVA: Dword; SecHSpace: Boolean):Dword;
var i, j : Integer;
    NewName : String;
    OldSize, NewAddr : Dword;
begin
DosHeader := PIMAGE_DOS_HEADER(WMemFile.Memory);
PeFHead := PIMAGE_FILE_HEADER(LongWord(DosHeader) + Longword(DosHeader.e_lfanew) + 4);
PeHead := PIMAGE_NT_HEADERS(Longword(DosHeader) + Longword(DosHeader.e_lfanew));
PeOHead := PIMAGE_OPTIONAL_HEADER(LongWord(DosHeader) + Longword(DosHeader.e_lfanew) + 24);
SecHead := PIMAGE_SECTION_HEADER(PeHead);
PreSec := PIMAGE_SECTION_HEADER(PeHead);;

Inc(PIMAGE_NT_HEADERS(SecHead));
Inc(PIMAGE_NT_HEADERS(PreSec));
for i:=1 to PeHead.FileHeader.NumberOfSections-1 do begin
    Inc(SecHead);
    Inc(PreSec);
end;

OldSize := SecHead.SizeOfRawData;

if (SecHSpace) then
begin
    Inc(SecHead);
    NewName := '.eXS' + #00#00#00#00;
    for j:= 0 to 7 do SecHead.Name[j] := NewName[j+1];
    SecHead.PhysicalAddress := $1000 + BiggestRawSize;
    NewAddr := PreSec.PhysicalAddress + PreSec.VirtualAddress;
    while (NewAddr mod PeOHead.SectionAlignment <> 0) do Inc(NewAddr);
    SecHead.VirtualAddress := NewAddr;
    SecHead.SizeOfRawData := $1000;
    NewAddr := PreSec.PointerToRawData + PreSec.SizeOfRawData;
    while (NewAddr mod PeOHead.FileAlignment <> 0) do Inc(NewAddr);
    SecHead.PointerToRawData := NewAddr;
    SecHead.Characteristics := $E00000E0;
    LoaderSectionVA := SecHead.VirtualAddress + PeOHead.ImageBase;
    Inc(PeHead.FileHeader.NumberOfSections);
    Result := SecHead.PointerToRawData;
end
else
begin
    NewName := '.eXS' + #00#00#00#00;
    for j:= 0 to 7 do SecHead.Name[j] := NewName[j+1];
    SecHead.PhysicalAddress := SecHead.PhysicalAddress + $1000 + BiggestRawSize;
    SecHead.SizeOfRawData := SecHead.SizeOfRawData + $1000;
    SecHead.Characteristics := $E00000E0;
    LoaderSectionVA := SecHead.VirtualAddress + PeOHead.ImageBase + OldSize;
    Result := SecHead.PointerToRawData + OldSize;
end;

PeOHead.SizeOfImage := PeOHead.SizeOfImage + $1000 + BiggestRawSize;

NewFileStream := TMemoryStream.Create;
NewFileStream.SetSize(WMemFile.Size + $1000);
WMemFile.Seek(0, soFromBeginning);
WMemFile.ReadBuffer(NewFileStream.Memory^, WMemFile.Size);
//ZeroMemory(Pointer(Int64(NewFileStream.Memory) + WMemFile.Size), $1000);
WMemFile.Free;
WMemFile := NewFileStream;
end;

function RvaToOffset(WMemFile: TMemoryStream; RVA : Dword) : TOffsetNSection;
var i : integer;
begin
        RvaToOffset.FFlag := False;

        DosHeader := PIMAGE_DOS_HEADER(WMemFile.Memory);
        PeHead := PIMAGE_NT_HEADERS(Longword(DosHeader) + Longword(DosHeader.e_lfanew));
        PeOHead := PIMAGE_OPTIONAL_HEADER(LongWord(DosHeader) + Longword(DosHeader.e_lfanew) + 24);
        SecHead := PIMAGE_SECTION_HEADER(PeHead);

        Inc(PIMAGE_NT_HEADERS(SecHead));

        for i:=1 to PeHead.FileHeader.NumberOfSections do
        begin
                if (RVA >= SecHead.VirtualAddress) then begin
                        if (RVA < SecHead.VirtualAddress + SecHead.SizeOfRawData) then begin
                                RvaToOffset.Offset := SecHead.PointerToRawData + (RVA - SecHead.VirtualAddress);
                                RvaToOffset.Base := SecHead.VirtualAddress;
                                RvaToOffset.Size := SecHead.SizeOfRawData;
                                RvaToOffset.Section := SecHead.Name;
                                RvaToOffset.FFlag := True;
                                Exit;
                        end;
                end;
                Inc(SecHead);
        end;
end;

{function OffsetToRva(Offset : Dword) : TRvaNSection;
var i : integer;
begin
        OffsetToRva.FFlag := False;

        DosH := PIMAGE_DOS_HEADER(WMemFile.Memory);
        PeH := PIMAGE_NT_HEADERS(Longword(DosH) + Longword(DosH.e_lfanew));
        PeOH := PIMAGE_OPTIONAL_HEADER(LongWord(DosHead) + Longword(DosHead.e_lfanew) + 24);
        SecH := PIMAGE_SECTION_HEADER(PeH);

        Inc(PIMAGE_NT_HEADERS(SecH));

        for i:=1 to PeH.FileHeader.NumberOfSections do
        begin
                if (Offset >= SecH.PointerToRawData) then begin
                        if (Offset < SecH.PointerToRawData + SecH.SizeOfRawData) then begin
                                OffsetToRva.RVA := Offset + SecH.VirtualAddress - SecH.PointerToRawData;
                                OffsetToRva.ImgBase := PeOH.ImageBase;
                                OffsetToRva.Section := SecH.Name;
                                OffsetToRva.FFlag := True;
                                Exit;
                        end;
                end;
                Inc(SecH);
        end;

end;}

end.
