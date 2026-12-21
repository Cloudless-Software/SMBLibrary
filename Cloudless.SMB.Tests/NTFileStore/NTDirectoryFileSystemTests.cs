/* Copyright (C) 2019-2026 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Cloudless.SMB.Win32;

namespace Cloudless.SMB.Tests
{
    [TestClass]
    public class NTDirectoryFileSystemTests : NTFileStoreTests
    {
        private static readonly string TestDirectoryPath = Path.Combine(Path.GetTempPath(), "Cloudless.SMB.Tests");

        static NTDirectoryFileSystemTests()
        {
            if (!Directory.Exists(TestDirectoryPath))
            {
                Directory.CreateDirectory(TestDirectoryPath);
            }
        }

        public NTDirectoryFileSystemTests() : base(new NTDirectoryFileSystem(TestDirectoryPath))
        {
        }

        [TestMethod]
        public override void TestCancel()
        {
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                Assert.Inconclusive();
            }

            base.TestCancel();
        }
    }
}
