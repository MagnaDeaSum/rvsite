// Hello.cs -- C# sample source. No csc/mcs/dotnet on this machine, so the C#
// sample in by-language is a "managed PE with mscoree.dll / _CorExeMain imports", which covers the .NET detection branch.
using System;
using System.Linq;

class Hello {
    static void Main(string[] args) {
        int[] v = {3, 1, 4, 1, 5};
        Console.WriteLine("rvsite-csharp-sample args={0} sum={1}", args.Length, v.Sum());
    }
}
