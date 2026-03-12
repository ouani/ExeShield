unit Main;

interface

uses
  Windows, Messages, SysUtils, Variants, Classes, Graphics, Controls, Forms,
  Dialogs, te_forms, te_engine, ComCtrls, te_extctrls, te_controls,
  StdCtrls, te_stddialogs, PeLib, MiscsFuncs, PackStuff, Math, Loader, RC4;

type
  TForm1 = class(TForm)
    TeThemeEngine1: TTeThemeEngine;
    TeForm21: TTeForm2;
    TeThemeList1: TTeThemeList;
    TeTabControl1: TTeTabControl;
    TeLabel1: TTeLabel;
    TeEditButton1: TTeEditButton;
    TeGroupBox1: TTeGroupBox;
    TeButton1: TTeButton;
    TeButton2: TTeButton;
    TeLabel2: TTeLabel;
    TeEdit1: TTeEdit;
    TeLabel3: TTeLabel;
    TeEdit2: TTeEdit;
    TeTrackBar1: TTeTrackBar;
    TeLabel6: TTeLabel;
    WorkFile: TOpenDialog;
    TeProgressBar1: TTeProgressBar;
    TeLabel7: TTeLabel;
    TeLabel8: TTeLabel;
    TeCheckBox1: TTeCheckBox;
    Memo1: TMemo;
    procedure TeEditButton1ButtonClick(Sender: TObject);
    procedure TeButton2Click(Sender: TObject);
    procedure TeButton1Click(Sender: TObject);
    procedure FormShow(Sender: TObject);
    procedure TeTrackBar1Change(Sender: TObject);
  private
    { Déclarations privées }
  public
    { Déclarations publiques }
    procedure Wrap();
  end;

procedure UpdateBar(TSize, CurSize : Dword);
procedure UpdateMemo(Line : String);

var
  Form1: TForm1;
  WMemFile : TMemoryStream;

implementation

{$R *.dfm}

procedure UpdateBar(TSize, CurSize : Dword);
var NewPos : Integer;
begin
NewPos := Floor((100 * CurSize) / TSize);
if ((NewPos > Form1.TeProgressBar1.Position) and (NewPos <= 100)) then
Form1.TeProgressBar1.Position := NewPos;
end;

procedure UpdateMemo(Line : String);
begin
Form1.Memo1.Lines.Add(Line);
end;

procedure TForm1.Wrap();
var OEP, LoaderSection, LoaderSectionVA, Ratio, BiggestRawSize : Dword;
    SectionsData : array [1..50] of TPackedSection;
    SecHSpace : Boolean;
    Key : String;
begin
        TeProgressBar1.Position := 0;

        WMemFile := TMemoryStream.Create;
        WMemFile.LoadFromFile(WorkFile.Filename);

        SetMemo(@UpdateMemo);
        Key := TeEdit1.Text;
        if not ValidPe(WMemFile) then begin
               ShowMessage('This File seems not to be a Valid PE File..');
               WMemFile.Free;
               Exit;
        end;

        {if not VerifPlace(WMemFile) then begin
               ShowMessage('Impossible to wrap this PE File :(..');
               WMemFile.Free;
               Exit;
        end;}

        SecHSpace := VerifPlace(WMemFile);

        if ExeShilded(WMemFile) then begin
               ShowMessage('File already ExeShielded..');
               WMemFile.Free;
               Exit;
        end;

        if TeCheckBox1.Checked then CopyFile(PChar(WorkFile.FileName), PChar(WorkFile.FileName + '.bak'), False);

        OEP := GetOEP(WMemFile);
        BiggestRawSize := BiggestRS(WMemFile);
        Ratio := PackPE(WMemFile, TeTrackBar1.Position, @UpdateBar, SectionsData, Key);

        if (Ratio = 0) then begin
               TeProgressBar1.Position := 100;
               ShowMessage('File not compressile :(.. Wrapping Continue Anyway..!');
               //WMemFile.Free;
               //Exit;
        end;
        LoaderSection := AddSection(WMemFile, BiggestRawSize, LoaderSectionVA, SecHSpace);
        UpdateEP(WMemFile, InjectLoader(WMemFile, GetImageBase(WMemFile), OEP, LoaderSection, LoaderSectionVA, BiggestRawSize, SectionsData, PChar(Key)));
        AddSig(WMemFile);
        TeProgressBar1.Position := 100;
        TeLabel8.Caption := '[Compression Ratio ' + IntToStr(Ratio) + '%]';

        WMemFile.SaveToFile(WorkFile.FileName);
        WMemFile.Free;
        ShowMessage('Job Done..');
end;

procedure TForm1.TeEditButton1ButtonClick(Sender: TObject);
begin
WorkFile.FileName:='*.*';
WorkFile.Filter:='All Supported Files|*.exe|Executables (*.exe)|*.exe';
if WorkFile.Execute then begin
TeEditButton1.Text := WorkFile.FileName;
end;
end;

procedure TForm1.TeButton2Click(Sender: TObject);
begin
Application.Terminate;
end;

procedure TForm1.TeButton1Click(Sender: TObject);
begin
if (TeEditButton1.Text = '....') then begin
        ShowMessage('Choose a file first..');
        Exit;
end
else Wrap();
end;

procedure TForm1.FormShow(Sender: TObject);
begin
TeProgressBar1.Position := 0;
TeLabel6.Caption := 'Compression Level (From 1 to 10) : ' + IntToStr(TeTrackBar1.Position);
end;

procedure TForm1.TeTrackBar1Change(Sender: TObject);
begin
TeLabel6.Caption := 'Compression Level (From 1 to 10) : ' + IntToStr(TeTrackBar1.Position);
end;

end.
