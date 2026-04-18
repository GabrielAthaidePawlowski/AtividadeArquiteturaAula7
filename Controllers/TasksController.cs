using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;
using TaskManager.Api.Data;
using TaskManager.Api.Models;

namespace TaskManager.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class TasksController : ControllerBase
{
    private readonly AppDbContext _context;
    private readonly ILogger<TasksController> _logger;

    public TasksController(AppDbContext context, ILogger<TasksController> logger)
    {
        _context = context;
        _logger = logger;
    }

    /// <summary>
    /// Extrai o UserId do token JWT (claim "sub" / NameIdentifier).
    /// </summary>
    private string GetUserId() =>
        User.FindFirst(ClaimTypes.NameIdentifier)?.Value
        ?? throw new UnauthorizedAccessException("UserId não encontrado no token.");

   //  ╔══════════════════════════════════════════════════════════════╗
    // ║  ETAPA 2 — Protejam os endpoints com [Authorize]             ║
    // ╚══════════════════════════════════════════════════════════════╝

    [Authorize] // 2.1: Adicionado Authorize para proteger o acesso
    [HttpGet]
    public async Task<IActionResult> GetTasks()
    {
        // 2.2: Extraindo userId e filtrando tarefas
        var userId = GetUserId();
        
        var tasks = await _context.Tasks
            .Where(t => t.UserId == userId) // Garante que o usuário só veja as SUAS tarefas
            .OrderByDescending(t => t.CreatedAt)
            .ToListAsync();

        return Ok(tasks);
    }

    [Authorize] // 2.3: Adicionado Authorize
    [HttpPost]
    public async Task<IActionResult> CreateTask([FromBody] CreateTaskRequest request)
    {
        // 2.4: Extraindo userId e criando a tarefa vinculada
        var userId = GetUserId();
        
        var task = new TaskItem
        {
            Title = request.Title,
            Description = request.Description,
            UserId = userId // Vincula a tarefa ao ID do usuário autenticado
        };

        _context.Tasks.Add(task);
        await _context.SaveChangesAsync();

        _logger.LogInformation("Tarefa {TaskId} criada por {UserId}", task.Id, userId);
        
        return CreatedAtAction(nameof(GetTasks), new { id = task.Id }, task);
    }

    // ╔══════════════════════════════════════════════════════════════╗
    // ║  ETAPA 3 — Restrinjam o DELETE com a Policy "CanDeleteTask"  ║
    // ╚══════════════════════════════════════════════════════════════╝

    /// <summary>
    /// DELETE /api/tasks/{id}
    /// Apenas Admin pode executar (Policy: CanDeleteTask).
    /// </summary>
    [Authorize(Policy = "CanDeleteTask")] // 3.2: Aplicada política restritiva para Admin
    [HttpDelete("{id}")]
    public async Task<IActionResult> DeleteTask(int id)
    {
        var task = await _context.Tasks.FindAsync(id);

        if (task is null)
            return NotFound(new { message = $"Tarefa {id} não encontrada." });

        _context.Tasks.Remove(task);
        await _context.SaveChangesAsync();

        _logger.LogInformation("Tarefa {TaskId} deletada por {UserId}", id, GetUserId());
        
        return NoContent();
    }
}
